using System.Globalization;
using Microsoft.Data.Sqlite;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Sync;

public sealed record SyncOptions
{
    /// <summary>Limit everything to these boards and their children (empty = the whole forum).</summary>
    public IReadOnlyCollection<long> Boards { get; init; } = [];
    /// <summary>Walk every listing page of every board: true, false, or null = when one is due.</summary>
    public bool? FullWalk { get; init; }
    public bool RetryFailed { get; init; }
    public int MaxPages { get; init; }
}

/// <param name="Full">Walk every listing page (a new board, a full walk, or the reconciliation); else newest first.</param>
public sealed record BoardWork(long Id, string Name, long? ParentId, long IndexTopics, long IndexPosts, long ArchiveTopics, long ArchivePosts,
    bool Full, string Why);

/// <summary>What one sync will do (brief §8.16), worked out from the tables and a board index, without a request.</summary>
public sealed record SyncPlan
{
    public required string IndexNote { get; init; }
    public required bool FullWalkDue { get; init; }
    public required bool FullWalk { get; init; }
    public string? LastFullWalk { get; init; }
    public required IReadOnlyList<BoardWork> Boards { get; init; }
    public required IReadOnlyList<(long Topic, long Start)> ReverifyPages { get; init; }
    public required long RecentPages { get; init; }
    public required IReadOnlyList<long> ReverifyProfiles { get; init; }
    public required IReadOnlyList<(long Topic, long Msg)> MissingPostChecks { get; init; }
    public required long SuspectedPosts { get; init; }
    public required IReadOnlyList<long> MissingTopicChecks { get; init; }
    public required IReadOnlyList<long> NewPosters { get; init; }
    public required bool MembersCrawled { get; init; }
    public required long Leftover { get; init; }
    public required long FailedToRetry { get; init; }
    public required bool Feed { get; init; }
    public required int TopicsPerPage { get; init; }
    public required int PostsPerPage { get; init; }

    public long ListingPages => Boards.Sum(b => b.Full ? BoardCrawl.Pages(b.IndexTopics, TopicsPerPage) : 1);

    /// <summary>Rough topic pages for the changes the board counts show: a page per new topic, plus new posts' pages.</summary>
    public long ChangedTopicPages => Boards.Where(b => !b.Full || b.ArchiveTopics > 0).Sum(b =>
        Math.Max(0, b.IndexTopics - b.ArchiveTopics) + (Math.Max(0, b.IndexPosts - b.ArchivePosts) + PostsPerPage - 1) / PostsPerPage);

    /// <summary>Requests besides the session check, before what the pages themselves reveal.</summary>
    public long Requests => (Feed ? 1 : 0) + ListingPages + ChangedTopicPages + ReverifyPages.Count + ReverifyProfiles.Count
                            + MissingPostChecks.Count + MissingTopicChecks.Count + NewPosters.Count + Leftover + FailedToRetry;
}

public static class SyncPlanner
{
    public const string LastFullWalkKey = "last_full_walk";
    public const string SinceKey = "sync_since";

    public static string? State(SqliteConnection c, string key) =>
        c.Scalar("SELECT value FROM sync_state WHERE key = $k", ("$k", key)) as string;

    public static void SetState(SqliteConnection c, string key, string? value)
    {
        if (value is null) c.Exec("DELETE FROM sync_state WHERE key = $k", ("$k", key));
        else c.Exec("INSERT INTO sync_state(key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value", ("$k", key), ("$v", value));
    }

    /// <summary>The last forum-wide full walk: a sync's, else the start of the last completed listings walk.</summary>
    public static string? LastFullWalk(SqliteConnection c) =>
        State(c, LastFullWalkKey)
        ?? c.Scalar("SELECT max(started_at) FROM crawl_runs WHERE kind = 'crawl-listings' AND status = 'completed'") as string;

    public static bool Completed(SqliteConnection c, string runKind) =>
        c.Long("SELECT count(*) FROM crawl_runs WHERE kind = $k AND status = 'completed'", ("$k", runKind)) > 0;

    /// <summary>Boards in scope: the ones asked for and their children, or every board on the index.</summary>
    public static List<BoardCount> Scope(BoardIndex index, IReadOnlyCollection<long> boards, IReadOnlyCollection<long> redirectBoards)
    {
        var all = ReconReport.Counts(index).Where(b => !b.IsRedirect && !redirectBoards.Contains(b.BoardId)).ToList();
        if (boards.Count == 0) return all;
        foreach (var id in boards)
            if (all.All(b => b.BoardId != id)) throw new ArgumentException($"board {id} isn't on the board index (or is a redirect board)");
        return all.Where(b => boards.Contains(b.BoardId) || b.ParentId is { } p && boards.Contains(p)).ToList();
    }

    /// <summary>Per board: (listed topics, Σ replies+1) of the topics the archive knows on it (not missing, not moved).</summary>
    public static Dictionary<long, (long Topics, long Posts)> ArchiveCounts(SqliteConnection c)
    {
        var d = new Dictionary<long, (long, long)>();
        using var cmd = c.Cmd("""
            SELECT board_id, count(*), coalesce(sum(replies + 1), 0) FROM topics
            WHERE last_listing_raw_id IS NOT NULL AND coalesce(is_moved, 0) = 0 AND missing_status IS NULL GROUP BY board_id
            """);
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetInt64(0)] = (r.GetInt64(1), r.GetInt64(2));
        return d;
    }

    /// <summary>Boards whose own counts on the index differ from the archive's (or every board / new boards in full).</summary>
    public static List<BoardWork> BoardsToWalk(SqliteConnection c, List<BoardCount> scope, bool fullWalk)
    {
        var archive = ArchiveCounts(c);
        var known = new HashSet<long>();
        using (var cmd = c.Cmd("SELECT id FROM boards"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) known.Add(r.GetInt64(0));
        var list = new List<BoardWork>();
        foreach (var b in scope)
        {
            var (at, ap) = archive.GetValueOrDefault(b.BoardId);
            var isNew = !known.Contains(b.BoardId);
            var differs = at != b.Topics || ap != b.Posts;
            if (!fullWalk && !isNew && !differs) continue;
            var why = isNew ? "new board" : fullWalk ? "full walk" : "counts changed";
            list.Add(new BoardWork(b.BoardId, b.Name, b.ParentId, b.Topics, b.Posts, at, ap, fullWalk || isNew, why));
        }
        return list;
    }

    public static SyncPlan Plan(SqliteConnection c, AppConfig cfg, BoardIndex index, string indexNote, DateTimeOffset now, SyncOptions o)
    {
        var s = cfg.Sync;
        var pp = cfg.Forum.PostsPerPage;
        var scope = Scope(index, o.Boards, cfg.Forum.RedirectBoards);
        var inScope = scope.Select(b => b.BoardId).ToHashSet();
        bool Scoped(long? board) => o.Boards.Count == 0 || board is { } b && inScope.Contains(b);

        var last = LastFullWalk(c);
        var due = last is null || string.CompareOrdinal(last, Iso.Utc(now.AddDays(-7 * s.FullWalkWeeks))) <= 0;
        var full = o.FullWalk ?? due;
        var boards = BoardsToWalk(c, scope, full);

        // rolling re-verification: pages holding recent posts not checked for 6 days, then the oldest-verified pages
        var boardOf = new Dictionary<long, long>();
        using (var cmd = c.Cmd("SELECT id, board_id FROM topics"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) boardOf[r.GetInt64(0)] = r.GetInt64(1);
        var verified = new Dictionary<(long, long), string?>();
        using (var cmd = c.Cmd("SELECT req_id, req_start, last_verified FROM work_queue WHERE kind = 'topic' AND status = 'done'"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) verified[(r.GetInt64(0), r.IsDBNull(1) ? 0 : r.GetInt64(1))] = r.NullableString(2);
        var pages = new List<(long, long)>();
        var chosen = new HashSet<(long, long)>();
        var weekAgo = Iso.Utc(now.AddDays(-6));
        using (var cmd = c.Cmd("""
            SELECT DISTINCT topic_id, (position / $pp) * $pp FROM posts
            WHERE missing_status IS NULL AND posted_utc >= $since ORDER BY topic_id, 2
            """, ("$pp", pp), ("$since", Iso.Utc(now.AddDays(-s.RecentDays)))))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var key = (r.GetInt64(0), r.GetInt64(1));
                if (!Scoped(boardOf.GetValueOrDefault(key.Item1)) || !verified.TryGetValue(key, out var at)) continue;
                if (at is not null && string.CompareOrdinal(at, weekAgo) > 0) continue;
                if (chosen.Add(key)) pages.Add(key);
            }
        var recent = pages.Count;
        var rolling = (verified.Count + s.ReverifyWeeks - 1) / s.ReverifyWeeks;
        foreach (var kv in verified.Where(kv => Scoped(boardOf.GetValueOrDefault(kv.Key.Item1)))
                     .OrderBy(kv => kv.Value ?? "", StringComparer.Ordinal).ThenBy(kv => kv.Key))
        {
            if (rolling-- <= 0) break;
            if (chosen.Add(kv.Key)) pages.Add(kv.Key);
        }
        if (pages.Count > s.MaxReverifyPages) pages = pages.Take(s.MaxReverifyPages).ToList();

        // profiles: only once the members step has run (before it, every poster would look new)
        var members = Completed(c, "crawl-members");
        var profiles = new List<long>();
        var posters = new List<long>();
        if (members && o.Boards.Count == 0)
        {
            var doneProfiles = c.Long("SELECT count(*) FROM work_queue WHERE kind = 'profile' AND status IN ('done', 'not_found')");
            var n = (doneProfiles + s.ProfileReverifyWeeks - 1) / s.ProfileReverifyWeeks;
            using (var cmd = c.Cmd("""
                SELECT req_id FROM work_queue WHERE kind = 'profile' AND status = 'done' ORDER BY coalesce(last_verified, ''), id LIMIT $n
                """, ("$n", n)))
            using (var r = cmd.ExecuteReader())
                while (r.Read()) profiles.Add(r.GetInt64(0));
            posters = NewPosters(c);
        }

        // missing checks: one lookup per topic for its lowest suspected post; page 1 of each suspected topic
        var postChecks = new List<(long, long)>();
        using (var cmd = c.Cmd("SELECT topic_id, min(msg_id), board_id FROM posts WHERE missing_status = 'suspected' GROUP BY topic_id ORDER BY topic_id"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                if (Scoped(r.NullableLong(2))) postChecks.Add((r.GetInt64(0), r.GetInt64(1)));
        var topicChecks = new List<long>();
        using (var cmd = c.Cmd("SELECT id, board_id FROM topics WHERE missing_status = 'suspected' ORDER BY id"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                if (Scoped(r.GetInt64(1))) topicChecks.Add(r.GetInt64(0));

        return new SyncPlan
        {
            IndexNote = indexNote, FullWalkDue = due, FullWalk = full, LastFullWalk = last, Boards = boards, ReverifyPages = pages, RecentPages = recent,
            ReverifyProfiles = profiles, MissingPostChecks = postChecks,
            SuspectedPosts = c.Long("SELECT count(*) FROM posts WHERE missing_status = 'suspected'"),
            MissingTopicChecks = topicChecks, NewPosters = posters, MembersCrawled = members,
            Leftover = c.Long("SELECT count(*) FROM work_queue WHERE status IN ('pending', 'in_progress')"),
            FailedToRetry = o.RetryFailed ? c.Long("SELECT count(*) FROM work_queue WHERE status = 'failed'") : 0,
            Feed = cfg.Sync.UseFeed && o.Boards.Count == 0, TopicsPerPage = cfg.Forum.TopicsPerPage, PostsPerPage = pp,
        };
    }

    /// <summary>Members who have posted but whose profile was never queued.</summary>
    public static List<long> NewPosters(SqliteConnection c)
    {
        var list = new List<long>();
        using var cmd = c.Cmd("""
            SELECT DISTINCT author_id FROM posts WHERE author_id IS NOT NULL
            AND author_id NOT IN (SELECT req_id FROM work_queue WHERE kind = 'profile') ORDER BY author_id
            """);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetInt64(0));
        return list;
    }

    /// <summary>The plan as lines for the dry run and the confirmation.</summary>
    public static List<string> Describe(SyncPlan p, Net.ForumUrls urls, int maxReverifyPages)
    {
        string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);
        var lines = new List<string>
        {
            $"sync plan ({p.IndexNote}):",
            $"  full walk: {(p.FullWalk ? "yes" : "no")} ({(p.LastFullWalk is null ? "never walked in full" : "last " + p.LastFullWalk)}{(p.FullWalkDue ? ", due" : ", not due")})",
        };
        if (p.Feed) lines.Add($"  GET {urls.UrlFor(Net.Request.Feed())}   (recent posts: any msg not archived marks its topic changed)");
        if (p.Boards.Count == 0) lines.Add("  boards: none changed");
        foreach (var b in p.Boards)
            lines.Add($"  board {b.Id} {b.Name}{(b.ParentId is { } par ? $" (child of {par})" : "")}: {b.Why}; index {N(b.IndexTopics)} topics / {N(b.IndexPosts)} posts, " +
                      $"archive {N(b.ArchiveTopics)} / {N(b.ArchivePosts)} -> " +
                      (b.Full ? $"every listing page ({N(BoardCrawl.Pages(b.IndexTopics, p.TopicsPerPage))})" : "listing newest first, while pages hold changed topics"));
        lines.Add("  changed topics: from the page holding their newest archived post (topic,T.msgM) to their last page; all pages if posts went missing");
        lines.Add($"  re-verify: {N(p.ReverifyPages.Count)} topic page(s) ({N(p.RecentPages)} with posts from the last weeks, the rest oldest-checked first; cap {N(maxReverifyPages)})" +
                  (p.MembersCrawled ? $", {N(p.ReverifyProfiles.Count)} profile(s)" : ""));
        if (!p.MembersCrawled) lines.Add("  profiles: none (the members step, crawl --members, hasn't completed yet)");
        else if (p.NewPosters.Count > 0) lines.Add($"  new posters' profiles: {N(p.NewPosters.Count)}");
        if (p.MissingPostChecks.Count + p.MissingTopicChecks.Count > 0)
            lines.Add($"  missing checks: {N(p.SuspectedPosts)} suspected post(s) in {N(p.MissingPostChecks.Count)} topic(s) (one lookup each), {N(p.MissingTopicChecks.Count)} suspected topic(s) (page 1)");
        if (p.Leftover > 0) lines.Add($"  left by an interrupted run: {N(p.Leftover)} item(s), continued first");
        if (p.FailedToRetry > 0) lines.Add($"  --retry-failed: {N(p.FailedToRetry)} failed page(s) tried again");
        lines.Add("  then: tables caught up; boards still not matching the index walked in full, topics short of posts fetched in full, once");
        lines.Add("  nothing is fetched twice in one sync; Ctrl+C stops after the current page; run again to continue");
        return lines;
    }
}
