using System.Globalization;
using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Crawl;

/// <summary>One board in a crawl plan, with its own counts (children subtracted) from the board index.</summary>
public sealed record PlannedBoard(long Id, string Name, long? ParentId, long Topics, long Posts, long ListingPages);

/// <summary>
/// What <c>crawl --board N</c> will fetch, from the stored board index (brief §8.15). Topic pages are known exactly
/// only after the listings: each topic has ⌈(replies+1)/per page⌉ pages, so the total lies between the topic count
/// and topics + ⌈posts/per page⌉.
/// </summary>
public sealed record BoardCrawlPlan(IReadOnlyList<PlannedBoard> Boards, bool Children)
{
    public long ListingPages => Boards.Sum(b => b.ListingPages);
    public long Topics => Boards.Sum(b => b.Topics);
    public long Posts => Boards.Sum(b => b.Posts);
    public long TopicPagesMin => Topics;
    public long TopicPagesMax(int postsPerPage) => Boards.Sum(b => b.Topics + (b.Posts + postsPerPage - 1) / postsPerPage);
}

public static class BoardCrawl
{
    public static string Group(string kind, long id) => $"{kind}:{id.ToString("D10", CultureInfo.InvariantCulture)}";

    public static long Pages(long items, int perPage) => Math.Max(1, (items + perPage - 1) / perPage);

    /// <summary>The plan for these boards (and their children unless excluded). Unknown or redirect boards are refused.</summary>
    public static BoardCrawlPlan Plan(BoardIndex index, IReadOnlyCollection<long> boards, bool children, int topicsPerPage)
    {
        var counts = ReconReport.Counts(index);
        var list = new List<PlannedBoard>();
        foreach (var id in boards)
        {
            var c = counts.FirstOrDefault(x => x.BoardId == id) ?? throw new ArgumentException($"board {id} isn't on the stored board index");
            if (c.IsRedirect) throw new ArgumentException($"board {id} is a redirect board: never requested (each request adds a click)");
            Add(c);
            if (children)
                foreach (var k in counts.Where(x => x.ParentId == id && !x.IsRedirect)) Add(k);
        }
        return new BoardCrawlPlan(list, children);

        void Add(BoardCount c)
        {
            if (list.Any(b => b.Id == c.BoardId)) return;
            list.Add(new PlannedBoard(c.BoardId, c.Name, c.ParentId, c.Topics, c.Posts, Pages(c.Topics, topicsPerPage)));
        }
    }

    /// <summary>Queues page 1 of every planned board; the listing handler queues the rest.</summary>
    public static int Seed(WorkQueue queue, BoardCrawlPlan plan) =>
        plan.Boards.Count(b => queue.Add(Request.Board(b.Id, 0), Priority.Listing, Group("board", b.Id), 1));

    /// <summary>Every non-redirect board on the index, top-level boards with their children (crawl --listings).</summary>
    public static BoardCrawlPlan PlanAll(BoardIndex index, int topicsPerPage, IReadOnlyCollection<long> redirectBoards) =>
        Plan(index, index.AllBoards.Where(b => !b.IsRedirect && !redirectBoards.Contains(b.BoardId)).Select(b => b.BoardId).ToList(), children: true, topicsPerPage);

    /// <summary>Queues page 1 of every planned board for a listings walk begun at <paramref name="since"/>.</summary>
    public static int SeedWalk(WorkQueue queue, BoardCrawlPlan plan, string since) =>
        plan.Boards.Count(b => queue.Fresh(Request.Board(b.Id, 0), Priority.Listing, since, Group("board", b.Id), 1));

    public const string WalkKey = "listings_walk_since";

    /// <summary>
    /// The start of the current listings walk: kept while listing pages are still pending (a resumed walk), otherwise a
    /// new walk begins now. Stored in sync_state.
    /// </summary>
    public static string WalkSince(Archive archive, DateTimeOffset now)
    {
        var c = archive.Connection;
        var pending = c.Long("SELECT count(*) FROM work_queue WHERE kind = 'board' AND status IN ('pending', 'in_progress')");
        var stored = c.Scalar("SELECT value FROM sync_state WHERE key = $k", ("$k", WalkKey)) as string;
        if (pending > 0 && stored is not null) return stored;
        var since = Iso.Utc(now);
        c.Exec("INSERT INTO sync_state(key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value", ("$k", WalkKey), ("$v", since));
        return since;
    }

    /// <summary>
    /// After a listings walk (milestone 6): per board, distinct topics on the stored listing pages (newest copy of each page,
    /// fetched at or after <paramref name="since"/> if given) against the board index, and the exact topic-page count:
    /// Σ⌈(replies+1)/per page⌉ (a moved stub counts 1).
    /// </summary>
    public static (List<string> Lines, long TopicPages, bool AllMatch) ListingsReport(RawStore raw, BoardCrawlPlan plan, int postsPerPage, long member, string? since = null)
    {
        var scope = plan.Boards.Select(b => b.Id).ToHashSet();
        var listings = new Dictionary<(long, long), BoardPage>();
        foreach (var s in raw.Iterate(kinds: ["board"], classes: ["valid", "unexpected"]))
        {
            if (s.Status != 200 || s.MemberId != member || s.ReqId is not { } id || !scope.Contains(id)) continue;
            if (since is not null && string.CompareOrdinal(s.FetchedAt, since) < 0) continue;
            try { listings[(id, s.ReqStart ?? 0)] = BoardPageParser.Parse(raw.Text(s), id); }
            catch (UnexpectedStructure) { }
        }
        var lines = new List<string>();
        long allTopics = 0, allPosts = 0, allPages = 0, single = 0, allListing = 0;
        var longest = (Topic: 0L, Posts: 0L);
        var ok = true;
        foreach (var b in plan.Boards)
        {
            var pagesSeen = listings.Keys.Count(k => k.Item1 == b.Id);
            var topics = listings.Where(kv => kv.Key.Item1 == b.Id).SelectMany(kv => kv.Value.Topics).GroupBy(t => t.TopicId).Select(g => g.Last()).ToList();
            var posts = topics.Where(t => !t.IsMoved).Sum(t => t.Replies + 1);
            var tpages = topics.Sum(t => t.IsMoved ? 1 : Pages(t.Replies + 1, postsPerPage));
            var match = topics.Count(t => !t.IsMoved) == b.Topics && posts == b.Posts && pagesSeen == b.ListingPages;
            ok &= match;
            lines.Add((match ? "  ok   " : "  WARN ") + string.Create(CultureInfo.InvariantCulture,
                $"board {b.Id} {b.Name}: {pagesSeen} of {b.ListingPages} listing page(s), {topics.Count:N0} topics (index {b.Topics:N0}), " +
                $"{posts:N0} posts (index {b.Posts:N0}) -> {tpages:N0} topic pages"));
            allTopics += topics.Count; allPosts += posts; allPages += tpages; allListing += pagesSeen;
            single += topics.Count(t => t.IsMoved || t.Replies + 1 <= postsPerPage);
            foreach (var t in topics.Where(t => t.Replies + 1 > longest.Posts)) longest = (t.TopicId, t.Replies + 1);
        }
        lines.Add(string.Create(CultureInfo.InvariantCulture,
            $"Total: {allListing:N0} listing pages, {allTopics:N0} topics (index {plan.Topics:N0}), {allPosts:N0} posts (index {plan.Posts:N0}); " +
            $"exact topic pages: {allPages:N0} ({single:N0} single-page topics; longest topic {longest.Topic}, {longest.Posts:N0} posts)"));
        return (lines, allPages, ok);
    }

    /// <summary>The newest stored board index served to the crawl account, or null.</summary>
    public static (StoredResponse Response, BoardIndex Index)? LatestIndex(RawStore raw, long member)
    {
        foreach (var s in raw.Iterate(kinds: ["board_index"], classes: ["valid"]).Where(s => s.Status == 200 && s.MemberId == member).Reverse())
        {
            try { return (s, BoardIndexParser.Parse(raw.Text(s))); }
            catch (UnexpectedStructure) { }
        }
        return null;
    }

    /// <summary>
    /// Counts from the stored pages of these boards (newest copy of each page), against the board index: topics listed vs
    /// the index, posts on topic pages vs Σ(replies+1), topic pages fetched vs computed (brief §6 lesson 4).
    /// </summary>
    public static List<string> Reconcile(RawStore raw, BoardCrawlPlan plan, int postsPerPage, long member)
    {
        var scope = plan.Boards.Select(b => b.Id).ToHashSet();
        var listings = new Dictionary<(long, long), BoardPage>();
        var pages = new Dictionary<(long, long), TopicPage>();
        foreach (var s in raw.Iterate(kinds: ["board", "topic"], classes: ["valid", "unexpected"]))
        {
            if (s.Status != 200 || s.MemberId != member || s.ReqId is not { } id) continue;
            try
            {
                if (s.Kind == "board" && scope.Contains(id)) listings[(id, s.ReqStart ?? 0)] = BoardPageParser.Parse(raw.Text(s), id);
                else if (s.Kind == "topic")
                {
                    var t = TopicStructure.Parse(raw.Text(s), id);
                    pages[(id, t.Start)] = t;
                }
            }
            catch (UnexpectedStructure) { }
        }
        var lines = new List<string>();
        long allTopics = 0, allPosts = 0, allExpected = 0, allPages = 0, allComputed = 0;
        foreach (var b in plan.Boards)
        {
            var topics = listings.Where(kv => kv.Key.Item1 == b.Id).SelectMany(kv => kv.Value.Topics)
                .GroupBy(t => t.TopicId).Select(g => g.Last()).ToList();
            var expectedPosts = topics.Sum(t => t.Replies + 1);
            var computed = topics.Sum(t => Pages(t.Replies + 1, postsPerPage));
            var ids = topics.Select(t => t.TopicId).ToHashSet();
            var mine = pages.Where(kv => ids.Contains(kv.Key.Item1)).ToList();
            var posts = mine.Sum(kv => (long)kv.Value.Posts.Count);
            var ok = topics.Count == b.Topics && posts == expectedPosts && mine.Count == computed;
            lines.Add((ok ? "  ok   " : "  WARN ") + string.Create(CultureInfo.InvariantCulture,
                $"board {b.Id} {b.Name}: {topics.Count:N0} topics listed (index {b.Topics:N0}), {posts:N0} posts on {mine.Count:N0} topic pages " +
                $"(listings say {expectedPosts:N0} posts on {computed:N0} pages; index {b.Posts:N0} posts)"));
            allTopics += topics.Count; allPosts += posts; allExpected += expectedPosts; allPages += mine.Count; allComputed += computed;
        }
        lines.Add(string.Create(CultureInfo.InvariantCulture,
            $"Total: {allTopics:N0} topics (index {plan.Topics:N0}), {allPosts:N0} posts (listings {allExpected:N0}, index {plan.Posts:N0}), " +
            $"{allPages:N0} of {allComputed:N0} topic pages"));
        return lines;
    }
}

/// <summary>
/// Listing pages: page 1 queues pages 2..last (from its page index) and, if wanted, child boards; every page queues
/// each topic's pages, ⌈(replies+1)/posts per page⌉ of them, computed from the listing (never from page links).
/// </summary>
/// <param name="queueTopics">False for <c>crawl --listings</c>: listings only.</param>
/// <param name="walkSince">For a listings walk: pages fetched since the walk began aren't queued again (WorkQueue.Fresh).</param>
public sealed class ListingHandler(AppConfig cfg, bool children, bool queueTopics = true, string? walkSince = null) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var id = result.Request.Id!.Value;
        var page = BoardPageParser.Parse(result.Text, id);
        void Listing(long board, long start, long seq)
        {
            if (walkSince is null) queue.Add(Request.Board(board, start), Priority.Listing, BoardCrawl.Group("board", board), seq);
            else queue.Fresh(Request.Board(board, start), Priority.Listing, walkSince, BoardCrawl.Group("board", board), seq);
        }

        if (page.Pagination.CurrentPage == 1)
        {
            for (var p = 2; p <= page.Pagination.LastPage; p++) Listing(id, (long)(p - 1) * cfg.Forum.TopicsPerPage, p);
            if (children)
                foreach (var c in page.ChildBoards.Where(c => !c.IsRedirect && !cfg.Forum.RedirectBoards.Contains(c.BoardId)))
                    Listing(c.BoardId, 0, 1);
        }
        if (!queueTopics) return;
        foreach (var t in page.Topics)
        {
            var n = t.IsMoved ? 1 : BoardCrawl.Pages(t.Replies + 1, cfg.Forum.PostsPerPage);
            for (var p = 0; p < n; p++)
                queue.Add(Request.Topic(t.TopicId, p * cfg.Forum.PostsPerPage), Priority.Topic, BoardCrawl.Group("topic", t.TopicId), p + 1);
        }
    }
}

/// <summary>Topic pages: a page showing more pages than were computed queues the extra ones (the topic grew).</summary>
public sealed class TopicHandler(AppConfig cfg) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var id = result.Request.Id!.Value;
        var page = TopicStructure.Parse(result.Text, id);
        for (var p = 1; p < page.Pagination.LastPage; p++)
            queue.Add(Request.Topic(id, (long)p * cfg.Forum.PostsPerPage), Priority.Topic, BoardCrawl.Group("topic", id), p + 1);
    }
}
