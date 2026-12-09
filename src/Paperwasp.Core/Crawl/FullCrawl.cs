using System.Globalization;
using Microsoft.Data.Sqlite;
using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Crawl;

/// <summary>One topic page the topic crawl will fetch: new to the queue, or a stored page that is out of date.</summary>
public sealed record PlannedPage(long TopicId, long Start, long Seq, bool Requeue);

/// <summary>
/// What <c>crawl --topics</c> will fetch (brief §8.15, D42, D19), worked out from the tables (built from the stored
/// listings) and the work queue, without a request.
/// </summary>
public sealed record TopicCrawlPlan(
    long Topics, long TopicPages, IReadOnlyList<PlannedPage> Pages, long AlreadyQueued, long Current, long Unchanged,
    long ChangedTopics, long FailedSkipped, long MovedStubs)
{
    public long NewPages => Pages.Count(p => !p.Requeue);
    public long Requeued => Pages.Count(p => p.Requeue);
    /// <summary>Pages this crawl fetches: planned now plus those already pending from an interrupted run.</summary>
    public long ToFetch => Pages.Count + AlreadyQueued;
}

public static class TopicCrawl
{
    /// <summary>
    /// For every listed topic, its ⌈(replies+1)/per page⌉ pages (a moved stub: 1). A page is skipped when it is
    /// already queued, failed earlier (failed pages are retried only on request), or stored and still current: fetched
    /// after the listing that describes the topic, or before it but the topic hasn't changed since (its archived posts
    /// are exactly replies+1 and end at the listed last msg). A changed topic is fetched again from the page holding its
    /// last known post (all of it if posts went missing).
    /// </summary>
    public static TopicCrawlPlan Plan(SqliteConnection c, int postsPerPage)
    {
        var listedAt = new Dictionary<long, string>();
        using (var cmd = c.Cmd("SELECT raw_id, fetched_at FROM fetch_log WHERE kind = 'board' AND raw_id IS NOT NULL"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) listedAt[r.GetInt64(0)] = r.GetString(1);

        var known = new Dictionary<long, (long Count, long MaxMsg)>();
        using (var cmd = c.Cmd("SELECT topic_id, count(*), max(msg_id) FROM posts WHERE missing_status IS NULL GROUP BY topic_id"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) known[r.GetInt64(0)] = (r.GetInt64(1), r.GetInt64(2));

        var queued = new Dictionary<(long, long), (string Status, string? Fetched)>();
        using (var cmd = c.Cmd("SELECT req_id, req_start, status, last_fetched FROM work_queue WHERE kind = 'topic'"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) queued[(r.GetInt64(0), r.IsDBNull(1) ? 0 : r.GetInt64(1))] = (r.GetString(2), r.NullableString(3));

        var pages = new List<PlannedPage>();
        long topics = 0, total = 0, already = 0, current = 0, unchanged = 0, changed = 0, failed = 0, moved = 0;
        using (var cmd = c.Cmd("""
            SELECT id, replies, coalesce(is_moved, 0), last_msg_id, last_listing_raw_id FROM topics
            WHERE last_listing_raw_id IS NOT NULL AND (replies IS NOT NULL OR is_moved = 1) ORDER BY id
            """))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var id = r.GetInt64(0);
                var isMoved = r.GetInt64(2) != 0;
                var posts = isMoved ? 0 : r.GetInt64(1) + 1;
                var lastMsg = r.NullableLong(3);
                var at = r.NullableLong(4) is { } lr ? listedAt.GetValueOrDefault(lr) : null;
                var n = isMoved ? 1 : BoardCrawl.Pages(posts, postsPerPage);
                topics++; total += n;
                if (isMoved) moved++;
                var k = known.GetValueOrDefault(id);
                var same = !isMoved && k.Count == posts && k.MaxMsg == lastMsg;
                // a changed topic: from the page holding its last known post (the start if posts went missing)
                var from = k.Count > 0 && k.Count <= posts ? (k.Count - 1) / postsPerPage : 0;
                var counted = false;
                for (var p = 0L; p < n; p++)
                {
                    var start = p * postsPerPage;
                    if (!queued.TryGetValue((id, start), out var q)) { pages.Add(new(id, start, p + 1, false)); continue; }
                    switch (q.Status)
                    {
                        case QStatus.Pending or QStatus.InProgress: already++; continue;
                        case QStatus.Failed or QStatus.ParseFailed: failed++; continue;
                    }
                    if (at is null || q.Fetched is not null && string.CompareOrdinal(q.Fetched, at) >= 0) { current++; continue; }
                    if (same || p < from) { unchanged++; continue; }
                    pages.Add(new(id, start, p + 1, true));
                    if (!counted) { changed++; counted = true; }
                }
            }
        return new TopicCrawlPlan(topics, total, pages, already, current, unchanged, changed, failed, moved);
    }

    /// <summary>Queues the plan in one transaction. Returns pages added or requeued.</summary>
    public static int Seed(Archive archive, WorkQueue queue, TopicCrawlPlan plan) =>
        archive.Connection.Tx(() => plan.Pages.Count(p =>
        {
            var req = Request.Topic(p.TopicId, p.Start);
            var group = BoardCrawl.Group("topic", p.TopicId);
            return p.Requeue ? queue.Requeue(req, Priority.Topic, group, p.Seq) : queue.Add(req, Priority.Topic, group, p.Seq);
        }));
}

/// <summary>What <c>crawl --members</c> will fetch (brief §8.15, D47): the member list, posters' profiles, avatars.</summary>
public sealed record MemberCrawlPlan(long Posters, long ProfilesToFetch, long ProfilesDone, bool MemberListStarted, long MemberListPages,
    long MemberListPending, long AvatarsQueued, long KnownMembers);

public static class MemberCrawl
{
    /// <summary>The first build counted ~19,440 members (389 pages); the real count comes from page 1.</summary>
    public const long EstimatedMembers = 19_440;

    public static MemberCrawlPlan Plan(SqliteConnection c, int membersPerPage)
    {
        var posters = c.Long("SELECT count(DISTINCT author_id) FROM posts WHERE author_id IS NOT NULL");
        var done = c.Long("""
            SELECT count(*) FROM work_queue WHERE kind = 'profile' AND status NOT IN ('pending', 'in_progress')
            AND req_id IN (SELECT DISTINCT author_id FROM posts WHERE author_id IS NOT NULL)
            """);
        var listStarted = c.Long("SELECT count(*) FROM work_queue WHERE kind = 'member_list'") > 0;
        var listPending = c.Long("SELECT count(*) FROM work_queue WHERE kind = 'member_list' AND status IN ('pending', 'in_progress')");
        var avatars = c.Long("SELECT count(*) FROM work_queue WHERE kind = 'avatar' AND status IN ('pending', 'in_progress')");
        var members = c.Long("SELECT count(*) FROM members");
        var pages = BoardCrawl.Pages(EstimatedMembers, membersPerPage);
        return new MemberCrawlPlan(posters, posters - done, done, listStarted, pages, listPending, avatars, members);
    }

    /// <summary>Queues member-list page 1 (it queues the rest) and the profile of every poster not fetched yet.</summary>
    public static (bool List, int Profiles) Seed(Archive archive, WorkQueue queue)
    {
        return archive.Connection.Tx(() =>
        {
            var list = queue.Add(Request.MemberList(0), Priority.MemberList, "mlist", 1);
            var ids = new List<long>();
            using (var cmd = archive.Connection.Cmd("SELECT DISTINCT author_id FROM posts WHERE author_id IS NOT NULL ORDER BY author_id"))
            using (var r = cmd.ExecuteReader())
                while (r.Read()) ids.Add(r.GetInt64(0));
            var n = ids.Count(id => queue.Add(Request.Profile(id), Priority.Profile, BoardCrawl.Group("member", id), 0));
            return (list, n);
        });
    }
}

/// <summary>Member list pages: page 1 queues pages 2..last from its page index.</summary>
public sealed class MemberListHandler(AppConfig cfg) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var start = result.Request.Start ?? 0;
        var page = MembersParser.ParseList(result.Text, start);
        if (page.Pagination.CurrentPage != 1) return;
        for (var p = 2; p <= page.Pagination.LastPage; p++)
            queue.Add(Request.MemberList((long)(p - 1) * cfg.Forum.MembersPerPage), Priority.MemberList, "mlist", p);
    }
}

/// <summary>
/// Profiles: the avatar is queued once if it is on the forum's own avatar paths (an http or bare-host form of such a
/// URL is normalised); off-site avatars (Gravatar, links) are only recorded by the extractor, never fetched (D9).
/// </summary>
public sealed class ProfileHandler(ForumUrls urls) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        var p = MembersParser.ParseProfile(result.Text, result.Request.Id!.Value);
        if (AvatarRequest(urls, p.AvatarUrl) is { } req) queue.Add(req, Priority.Avatar, "avatar", 0);
    }

    public static Request? AvatarRequest(ForumUrls urls, string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var abs = url.StartsWith("//", StringComparison.Ordinal) ? "https:" + url : url;
        abs = urls.NormaliseRedirect(abs);
        return urls.IsAllowedAvatarUrl(abs) ? Request.Avatar(abs) : null;
    }
}

public static class PlanText
{
    public static string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>"about 21 h 30 min" at the average gap plus a typical response.</summary>
    public static string Duration(long requests, double secondsEach)
    {
        var t = TimeSpan.FromSeconds(requests * secondsEach);
        return t.TotalHours >= 1 ? $"{(int)t.TotalHours} h {t.Minutes:00} min" : $"{Math.Max(1, (int)Math.Round(t.TotalMinutes))} min";
    }
}
