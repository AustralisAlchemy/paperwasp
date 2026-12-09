using System.Globalization;
using Microsoft.Data.Sqlite;
using Paperwasp.Crawl;
using Paperwasp.Extract;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Sync;

/// <summary>
/// One weekly sync on an open run context (brief §8.16, D51, D26): session check (the board index is also the first
/// change check), catch up, plan, seed, run the queue, catch up, one reconciliation pass, run again, catch up, summary.
/// Shared by `paperwasp sync` and the scheduled entry point.
/// </summary>
public sealed class SyncSession
{
    private readonly RunContext _ctx;
    private readonly SyncOptions _o;
    private readonly List<string> _holds = [];
    private SyncWork? _work;
    private List<BoardCount>? _scope;
    private bool _reconciled;

    public SyncPlan? Plan { get; private set; }
    public string? Since => _work?.Since;
    public IReadOnlyList<string> Holds => _holds;

    public SyncSession(RunContext ctx, SyncOptions o)
    {
        _ctx = ctx;
        _o = o;
        ctx.Fetcher.Policy.AllowTopicMsg = true; // sync mode (brief §8.2)
    }

    private SqliteConnection C => _ctx.Archive.Connection;

    /// <summary>Why a sync can't start yet, or null. Works on a read-only connection.</summary>
    public static string? NotReady(SqliteConnection c)
    {
        if (c.UserVersion() < Archive.ContentVersion) return "the archive has no content yet: run the crawls first";
        if (!SyncPlanner.Completed(c, "crawl-topics"))
            return "the full topic crawl (paperwasp crawl --topics) hasn't completed yet: finish it first, so the sync works from a complete archive";
        var pending = c.Long("SELECT count(*) FROM work_queue WHERE status IN ('pending', 'in_progress')");
        if (pending > 0 && SyncPlanner.State(c, SyncPlanner.SinceKey) is null)
            return $"{pending:N0} queued page(s) from a crawl are still pending: finish that crawl first";
        return null;
    }

    /// <summary>The start of this sync: kept while items from an interrupted sync are still queued, otherwise now.</summary>
    private string StartSince()
    {
        var stored = SyncPlanner.State(C, SyncPlanner.SinceKey);
        var pending = C.Long("SELECT count(*) FROM work_queue WHERE status IN ('pending', 'in_progress')");
        if (stored is not null && pending > 0) return stored;
        var now = Iso.Utc(_ctx.Clock.UtcNow);
        SyncPlanner.SetState(C, SyncPlanner.SinceKey, now);
        return now;
    }

    public void CatchUp()
    {
        var st = new Extractor(_ctx.Config, _ctx.Archive, _ctx.Raw).CatchUp();
        _ctx.Log.Info($"tables {(st.Rebuilt ? "rebuilt" : "caught up")}: {st.Applied} page(s) applied, {st.Failed} failed, up to raw {st.LastRawId}");
        foreach (var f in st.Failures) _ctx.Log.Warn($"extract: {f}");
        foreach (var h in st.NewHolds)
        {
            _holds.Add(h);
            _ctx.Log.Warn($"circuit breaker held {h}");
        }
    }

    /// <summary>The runner options for this sync (checks, handlers, catch-ups, the reconciliation pass, stop checks).</summary>
    public RunnerOptions Options() => new()
    {
        MaxPages = _o.MaxPages,
        StopAtFirstParseFailure = false,
        MaxParseFailures = _ctx.Config.Limits.MaxParseFailures,
        Checks = _ctx.Validate.For,
        CatchUp = CatchUp,
        Handlers = item => _work?.HandlerFor(item),
        OnQueueEmpty = Reconcile,
        StopCheck = StopReason,
    };

    /// <summary>Session check, catch-up, plan and seed (the runner's first step).</summary>
    public void Start(long runId)
    {
        var f = _ctx.Fetcher;
        f.LoadRobots();
        var board = _ctx.Login.Ensure();
        CatchUp();
        BoardIndex index;
        try { index = BoardIndexParser.Parse(board.Text); }
        catch (UnexpectedStructure e) { throw new StopRun($"the board index doesn't look as expected: {e.Message}", board); }
        foreach (var b in index.AllBoards.SelectMany(b => b.Children.Where(c => c.IsRedirect).Select(c => c.BoardId)
                     .Concat(b.IsRedirect ? [b.BoardId] : [])))
        {
            f.Policy.AddRedirectBoard(b);
            if (!_ctx.Config.Forum.RedirectBoards.Contains(b)) _ctx.Config.Forum.RedirectBoards.Add(b);
        }
        _scope = SyncPlanner.Scope(index, _o.Boards, _ctx.Config.Forum.RedirectBoards);
        var since = StartSince();
        _work = new SyncWork(_ctx.Config, C, _ctx.Queue, since, _o.RetryFailed, _o.Boards.Count == 0 ? null : _scope.Select(b => b.BoardId).ToHashSet());
        Plan = SyncPlanner.Plan(C, _ctx.Config, index, $"board index fetched {Iso.Utc(board.FetchedAt)}", _ctx.Clock.UtcNow, _o);
        var n = _work.Seed(Plan, _ctx.Queue);
        _ctx.Log.Info($"sync since {since}: queued {n} item(s): {Plan.Boards.Count} board(s){(Plan.FullWalk ? " (full walk)" : "")}, " +
                      $"{Plan.ReverifyPages.Count} re-verify page(s), {Plan.ReverifyProfiles.Count} profile(s), {Plan.MissingPostChecks.Count + Plan.MissingTopicChecks.Count} missing check(s)" +
                      (Plan.Feed ? ", the feed" : ""));
    }

    /// <summary>
    /// Once, when the queue runs dry: catch up, then walk in full the boards whose counts still differ from the index,
    /// fetch in full the topics with fewer archived posts than replies + 1, and fetch the profiles of first-time posters.
    /// </summary>
    private bool Reconcile()
    {
        if (_reconciled || _work is null || _scope is null) return false;
        _reconciled = true;
        CatchUp();
        if (_holds.Count > 0) return false;
        var before = _work.Queued;
        foreach (var b in SyncPlanner.BoardsToWalk(C, _scope, fullWalk: false))
        {
            _ctx.Log.Info($"reconciliation: board {b.Id} {b.Name}: index {b.IndexTopics}/{b.IndexPosts}, archive {b.ArchiveTopics}/{b.ArchivePosts}: walking it in full");
            _work.Want(Request.Board(b.Id, 0), Priority.FullWalkListing, 1);
        }
        var shortTopics = new List<(long Id, long Replies, long Board)>();
        using (var cmd = C.Cmd("""
            SELECT t.id, t.replies, t.board_id FROM topics t
            WHERE t.last_listing_raw_id IS NOT NULL AND coalesce(t.is_moved, 0) = 0 AND t.missing_status IS NULL AND t.replies IS NOT NULL
            AND (SELECT count(*) FROM posts p WHERE p.topic_id = t.id AND p.missing_status IS NULL) < t.replies + 1
            ORDER BY t.id
            """))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) shortTopics.Add((r.GetInt64(0), r.GetInt64(1), r.GetInt64(2)));
        var topics = 0;
        foreach (var t in shortTopics.Where(t => _work.InScope(t.Board)))
        {
            var q = _work.Queued;
            _work.AllPages(t.Id, t.Replies + 1);
            if (_work.Queued > q) topics++;
        }
        if (topics > 0) _ctx.Log.Info($"reconciliation: {topics} topic(s) with fewer archived posts than replies + 1: fetching them in full");
        if (_o.Boards.Count == 0 && SyncPlanner.Completed(C, "crawl-members"))
            foreach (var m in SyncPlanner.NewPosters(C)) _work.Want(Request.Profile(m), Priority.Profile, 0);
        var added = _work.Queued - before;
        _ctx.Log.Info(added > 0 ? $"reconciliation queued {added} item(s)" : "reconciliation: everything matches");
        return added > 0;
    }

    /// <summary>Stops the sync when the circuit breaker held a run, or when too many posts seen in it got new versions.</summary>
    private string? StopReason()
    {
        if (_holds.Count > 0)
            return $"circuit breaker: {_holds[0]}. Check the pages, then `paperwasp sync --release-hold RUN` if the deletions are real";
        if (_ctx.Recorder.RunId is not { } run) return null;
        var seen = C.Long("SELECT count(*) FROM posts WHERE last_raw_id IN (SELECT raw_id FROM fetch_log WHERE run_id = $r)", ("$r", run));
        if (seen < 200) return null;
        var changed = C.Long("""
            SELECT count(DISTINCT msg_id) FROM post_versions WHERE change_kind IN ('edit', 'render')
            AND raw_id IN (SELECT raw_id FROM fetch_log WHERE run_id = $r)
            """, ("$r", run));
        return changed > _ctx.Config.Sync.MassChangeRatio * seen
            ? $"{changed} of {seen} posts seen in this sync got new versions (more than {_ctx.Config.Sync.MassChangeRatio:P0}): probably an SMF upgrade " +
              "or theme change; the new versions are kept. Check a few pages, then run the sync again"
            : null;
    }

    /// <summary>After the run: bookkeeping and the summary (printed, logged, kept in crawl_runs.notes).</summary>
    public SyncSummary Finish(RunResult r)
    {
        var since = Since ?? Iso.Utc(_ctx.Clock.UtcNow);
        if (r.Status == "completed")
        {
            if (_o.Boards.Count == 0 && Plan is { FullWalk: true }) SyncPlanner.SetState(C, SyncPlanner.LastFullWalkKey, since);
            SyncPlanner.SetState(C, SyncPlanner.SinceKey, null);
            SyncPlanner.SetState(C, "last_sync_ok", Iso.Utc(_ctx.Clock.UtcNow));
        }
        var s = SyncSummary.Build(C, r, since, _work?.Feed ?? [], _holds, _ctx.Clock.UtcNow);
        _ctx.Archive.EndRun(r.RunId, r.Status, r.Reason, s);
        foreach (var l in s.Lines()) _ctx.Log.Info("summary: " + l.Trim());
        return s;
    }
}

/// <summary>What a sync did (brief §8.16 step 10).</summary>
public sealed record SyncSummary
{
    public long Requests { get; init; }
    public long Bytes { get; init; }
    public double Minutes { get; init; }
    public long NewTopics { get; init; }
    public long NewPosts { get; init; }
    public Dictionary<string, long> Versions { get; init; } = [];
    public Dictionary<string, long> Missing { get; init; } = [];
    public Dictionary<string, long> Work { get; init; } = [];
    public IReadOnlyDictionary<string, int> Outcomes { get; init; } = new Dictionary<string, int>();
    public List<long> FeedGaps { get; init; } = [];
    public bool FeedChecked { get; init; }
    public IReadOnlyList<string> Holds { get; init; } = [];

    public static string WorkName(int priority) => priority switch
    {
        Priority.SessionCheck => "session",
        Priority.Feed => "feed",
        Priority.Listing => "changed listing",
        Priority.FullWalkListing => "full-walk listing",
        Priority.Topic => "topic sync",
        Priority.MissingCheck => "missing check",
        Priority.Profile => "new poster profile",
        Priority.Avatar => "avatar",
        Priority.ReverifyTopic => "re-verify topic",
        Priority.ReverifyProfile => "re-verify profile",
        _ => $"priority {priority}",
    };

    public static SyncSummary Build(SqliteConnection c, RunResult r, string since, IReadOnlyList<FeedPost> feed, IReadOnlyList<string> holds, DateTimeOffset now)
    {
        Dictionary<string, long> Group(string sql, params (string, object?)[] args)
        {
            var d = new Dictionary<string, long>(StringComparer.Ordinal);
            using var cmd = c.Cmd(sql, args);
            using var rd = cmd.ExecuteReader();
            while (rd.Read()) d[rd.GetString(0)] = rd.GetInt64(1);
            return d;
        }
        var work = new Dictionary<string, long>(StringComparer.Ordinal);
        using (var cmd = c.Cmd("""
            SELECT coalesce(q.priority, 0), count(*) FROM fetch_log f LEFT JOIN work_queue q ON q.id = f.queue_id WHERE f.run_id = $r GROUP BY 1 ORDER BY 1
            """, ("$r", r.RunId)))
        using (var rd = cmd.ExecuteReader())
            while (rd.Read()) work[WorkName(rd.GetInt32(0))] = rd.GetInt64(1);
        var started = c.Scalar("SELECT started_at FROM crawl_runs WHERE id = $r", ("$r", r.RunId)) as string;
        var minutes = started is not null && DateTimeOffset.TryParse(started, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var st)
            ? (now - st).TotalMinutes : 0;
        return new SyncSummary
        {
            Requests = r.Requests, Bytes = r.Bytes, Minutes = minutes,
            NewTopics = c.Long("SELECT count(*) FROM topics WHERE first_seen_at >= $s", ("$s", since)),
            NewPosts = c.Long("SELECT count(*) FROM posts WHERE first_seen_at >= $s", ("$s", since)),
            Versions = Group("SELECT change_kind, count(*) FROM post_versions WHERE seen_at >= $s GROUP BY change_kind ORDER BY 1", ("$s", since)),
            Missing = Group("SELECT kind || ' ' || status, count(*) FROM missing_events WHERE at >= $s GROUP BY 1 ORDER BY 1", ("$s", since)),
            Work = work, Outcomes = r.Outcomes, FeedChecked = feed.Count > 0,
            FeedGaps = feed.Where(p => c.Long("SELECT count(*) FROM posts WHERE msg_id = $m", ("$m", p.MsgId)) == 0).Select(p => p.MsgId).ToList(),
            Holds = holds,
        };
    }

    public List<string> Lines()
    {
        string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);
        string Join(IReadOnlyDictionary<string, long> d) => d.Count == 0 ? "none" : string.Join(", ", d.Select(kv => $"{kv.Key} {N(kv.Value)}"));
        var l = new List<string>
        {
            string.Create(CultureInfo.InvariantCulture, $"{N(Requests)} request(s), {Bytes / 1048576.0:0.0} MB, {Minutes:0} min"),
            $"new: {N(NewTopics)} topic(s), {N(NewPosts)} post(s); post versions: {Join(Versions)}",
            $"missing: {Join(Missing)}",
            $"work: {Join(Work)}",
        };
        var odd = Outcomes.Where(kv => kv.Key != QStatus.Done).ToDictionary(kv => kv.Key, kv => (long)kv.Value);
        if (odd.Count > 0) l.Add($"outcomes other than done: {Join(odd)}");
        if (FeedChecked)
            l.Add(FeedGaps.Count == 0 ? "feed: every recent post is archived"
                : $"feed gaps: {N(FeedGaps.Count)} recent post(s) not archived ({string.Join(", ", FeedGaps.Take(10))}{(FeedGaps.Count > 10 ? ", ..." : "")})");
        foreach (var h in Holds) l.Add($"circuit breaker held {h}");
        return l;
    }
}
