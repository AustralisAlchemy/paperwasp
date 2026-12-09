using Microsoft.Data.Sqlite;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Sync;

/// <summary>
/// Queues a sync's work (brief §8.16). Every page goes through <see cref="Want"/>: queued unless already pending or
/// fetched since this sync began (so nothing is fetched twice in one sync, and a resumed sync skips what it has), and
/// never a page that failed for good unless --retry-failed. The priority says how a page is handled, so a resumed
/// sync behaves the same. Handlers read the tables (as of the last catch-up) to decide what changed; they never write
/// content tables.
/// </summary>
public sealed class SyncWork(AppConfig cfg, SqliteConnection c, WorkQueue queue, string since, bool retryFailed, ISet<long>? scope)
{
    private readonly int _pp = cfg.Forum.PostsPerPage;
    private readonly int _tpp = cfg.Forum.TopicsPerPage;

    public string Since => since;
    /// <summary>Msg ids in the feed fetched by this sync (for the feed-gap report).</summary>
    public List<FeedPost> Feed { get; } = [];
    public int Queued { get; private set; }

    public bool InScope(long? board) => scope is null || board is { } b && scope.Contains(b);

    public bool Want(Request req, int priority, long? seq = null)
    {
        if (!retryFailed && queue.For(req) is { Status: QStatus.Failed or QStatus.ParseFailed }) return false;
        var added = queue.Fresh(req, priority, since, WorkQueue.GroupFor(req), seq);
        if (added) Queued++;
        return added;
    }

    private (long Count, long? MaxMsg) Known(long topic)
    {
        using var cmd = c.Cmd("SELECT count(*), max(msg_id) FROM posts WHERE topic_id = $t AND missing_status IS NULL", ("$t", topic));
        using var r = cmd.ExecuteReader();
        r.Read();
        return (r.GetInt64(0), r.NullableLong(1));
    }

    /// <summary>Every page of a topic for this many posts (at least page 1; page 1 reveals the rest).</summary>
    public void AllPages(long topic, long? posts)
    {
        var n = BoardCrawl.Pages(Math.Max(1, posts ?? 1), _pp);
        for (var p = 0L; p < n; p++) Want(Request.Topic(topic, p * _pp), Priority.Topic, p + 1);
    }

    /// <summary>
    /// A changed topic: unknown or with no archived posts, or with fewer replies than posts archived (something went
    /// missing): every page. Otherwise the page holding its newest archived post (topic,T.msgM) and the pages after it.
    /// </summary>
    public void TopicChanged(long topic, long? replies)
    {
        replies ??= c.Scalar("SELECT replies FROM topics WHERE id = $t", ("$t", topic)) is long r ? r : null;
        var (count, maxMsg) = Known(topic);
        if (count == 0 || maxMsg is null || replies is { } n && n + 1 < count) AllPages(topic, replies + 1);
        else Want(Request.TopicMsg(topic, maxMsg.Value), Priority.Topic, 0);
    }

    /// <summary>The handler for a queue item, chosen by its kind and priority.</summary>
    public IPageHandler? HandlerFor(WorkItem item) => (item.Request.Kind, item.Priority) switch
    {
        (Kind.Feed, _) => new FeedHandler(this, c),
        (Kind.Board, _) => new SyncListingHandler(this, c, _tpp, cfg.Forum.RedirectBoards),
        (Kind.TopicMsg, _) => new TopicMsgHandler(this, c, _pp),
        (Kind.Topic, Priority.Topic) => new SyncTopicHandler(this, _pp),
        (Kind.Profile, Priority.Profile) => new ProfileHandler(new ForumUrls(cfg.Forum.BaseUrl)),
        _ => null,
    };

    /// <summary>The plan's work, queued in one transaction. Returns items queued.</summary>
    public int Seed(SyncPlan plan, WorkQueue q)
    {
        var before = Queued;
        c.Tx(() =>
        {
            if (retryFailed) q.RequeueStatus(QStatus.Failed);
            if (plan.Feed) Want(Request.Feed(), Priority.Feed);
            foreach (var b in plan.Boards) Want(Request.Board(b.Id, 0), b.Full ? Priority.FullWalkListing : Priority.Listing, 1);
            foreach (var (t, m) in plan.MissingPostChecks) Want(Request.TopicMsg(t, m), Priority.MissingCheck, 0);
            foreach (var t in plan.MissingTopicChecks) Want(Request.Topic(t, 0), Priority.MissingCheck, 1);
            foreach (var m in plan.NewPosters) Want(Request.Profile(m), Priority.Profile, 0);
            foreach (var (t, s) in plan.ReverifyPages) Want(Request.Topic(t, s), Priority.ReverifyTopic, s / _pp + 1);
            foreach (var m in plan.ReverifyProfiles) Want(Request.Profile(m), Priority.ReverifyProfile, 0);
        });
        return Queued - before;
    }
}

/// <summary>The recent-posts feed: any msg the archive doesn't have marks its topic changed (cross-check only, never content).</summary>
public sealed class FeedHandler(SyncWork w, SqliteConnection c) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var posts = FeedParser.Parse(result.Text);
        w.Feed.Clear();
        w.Feed.AddRange(posts);
        foreach (var t in posts.Where(p => w.InScope(p.BoardId) && c.Long("SELECT count(*) FROM posts WHERE msg_id = $m", ("$m", p.MsgId)) == 0)
                     .Select(p => p.TopicId).Distinct())
            w.TopicChanged(t, null);
    }
}

/// <summary>
/// A listing page in a sync. A topic changed if its (replies, last msg) differ from the archive's; a newest-first walk
/// goes on to the next page while a page held a changed non-sticky topic (sticky topics sit on page 1 whatever their
/// age). A full walk (FullWalkListing) queues every page from page 1. A new moved stub: one request (its 301). Unknown
/// child boards are walked in full.
/// </summary>
public sealed class SyncListingHandler(SyncWork w, SqliteConnection c, int topicsPerPage, IReadOnlyCollection<long> redirectBoards) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var id = result.Request.Id!.Value;
        var page = BoardPageParser.Parse(result.Text, id);
        var full = item.Priority == Priority.FullWalkListing;
        var pag = page.Pagination;
        if (pag.CurrentPage == 1)
        {
            if (full)
                for (var p = 2; p <= pag.LastPage; p++) w.Want(Request.Board(id, (long)(p - 1) * topicsPerPage), Priority.FullWalkListing, p);
            foreach (var ch in page.ChildBoards.Where(ch => !ch.IsRedirect && !redirectBoards.Contains(ch.BoardId)))
                if (c.Long("SELECT count(*) FROM boards WHERE id = $b", ("$b", ch.BoardId)) == 0)
                    w.Want(Request.Board(ch.BoardId, 0), Priority.FullWalkListing, 1);
        }
        var changed = false;
        foreach (var t in page.Topics)
        {
            long? replies = null, lastMsg = null;
            var moved = false;
            var known = false;
            using (var cmd = c.Cmd("SELECT replies, last_msg_id, coalesce(is_moved, 0) FROM topics WHERE id = $t", ("$t", t.TopicId)))
            using (var r = cmd.ExecuteReader())
                if (r.Read()) { known = true; replies = r.NullableLong(0); lastMsg = r.NullableLong(1); moved = r.GetInt64(2) != 0; }
            if (t.IsMoved)
            {
                if (!known || !moved) w.Want(Request.Topic(t.TopicId, 0), Priority.Topic, 1);
                continue;
            }
            if (known && replies == t.Replies && lastMsg == t.LastMsgId) continue;
            if (!t.IsSticky) changed = true;
            w.TopicChanged(t.TopicId, t.Replies);
        }
        if (!full && changed && pag.CurrentPage < pag.LastPage)
            w.Want(Request.Board(id, (long)pag.CurrentPage * topicsPerPage), Priority.Listing, pag.CurrentPage + 1);
    }
}

/// <summary>A topic page fetched because its topic changed: the pages after it (a topic that grew).</summary>
public sealed class SyncTopicHandler(SyncWork w, int postsPerPage) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var id = result.Request.Id!.Value;
        var page = TopicStructure.Parse(result.Text, id);
        for (var p = page.Pagination.CurrentPage; p < page.Pagination.LastPage; p++)
            w.Want(Request.Topic(id, (long)p * postsPerPage), Priority.Topic, p + 1);
    }
}

/// <summary>
/// topic,T.msgM: SMF serves the aligned page holding msg M (or where it would be). For a changed topic (priority Topic):
/// the pages after it, and the page before when this one overlaps no archived post. For any lookup: if the page isn't
/// the last, the next suspected post beyond it gets its own lookup (D53: never the same page twelve times).
/// </summary>
public sealed class TopicMsgHandler(SyncWork w, SqliteConnection c, int postsPerPage) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var id = result.Request.Id!.Value;
        var page = TopicStructure.Parse(result.Text, id);
        var pag = page.Pagination;
        if (item.Priority == Priority.Topic)
        {
            for (var p = pag.CurrentPage; p < pag.LastPage; p++) w.Want(Request.Topic(id, (long)p * postsPerPage), Priority.Topic, p + 1);
            var overlaps = page.Posts.Any(s => c.Long("SELECT count(*) FROM posts WHERE msg_id = $m AND topic_id = $t", ("$m", s.MsgId), ("$t", id)) > 0);
            if (!overlaps && page.Start > 0) w.Want(Request.Topic(id, page.Start - postsPerPage), Priority.Topic, pag.CurrentPage - 1);
        }
        if (pag.CurrentPage < pag.LastPage)
        {
            var lastOnPage = page.Posts.Max(s => s.MsgId);
            if (c.Scalar("SELECT min(msg_id) FROM posts WHERE topic_id = $t AND missing_status = 'suspected' AND msg_id > $m",
                    ("$t", id), ("$m", lastOnPage)) is long next)
                w.Want(Request.TopicMsg(id, next), Priority.MissingCheck, 0);
        }
    }
}
