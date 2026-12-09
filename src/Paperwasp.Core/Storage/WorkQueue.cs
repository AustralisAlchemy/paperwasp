using System.Globalization;
using Microsoft.Data.Sqlite;
using Paperwasp.Net;

namespace Paperwasp.Storage;

public static class QStatus
{
    public const string Pending = "pending";
    public const string InProgress = "in_progress";
    public const string Done = "done";
    public const string NotFound = "not_found";
    public const string ParseFailed = "parse_failed";
    public const string Failed = "failed";
}

/// <summary>Priorities (lower first; brief §8.15, §8.16). The priority also says how a page is handled.</summary>
public static class Priority
{
    public const int SessionCheck = 0;
    public const int Feed = 5;
    public const int Listing = 10;
    public const int FullWalkListing = 11;
    public const int MemberList = 20;
    public const int Topic = 50;
    public const int MissingCheck = 55;
    public const int Profile = 60;
    public const int Avatar = 70;
    public const int ReverifyTopic = 80;
    public const int ReverifyProfile = 85;
    public const int Recon = 90;
}

public sealed record WorkItem
{
    public required long Id { get; init; }
    public required Request Request { get; init; }
    public required string Url { get; init; }
    public required int Priority { get; init; }
    public string? GroupKey { get; init; }
    public required long Seq { get; init; }
    public required string Status { get; init; }
    public required int Attempts { get; init; }
    public string? LastError { get; init; }
    public string? LastFetched { get; init; }
    public string? LastVerified { get; init; }
    public string? NextDue { get; init; }
    public long? LastRawId { get; init; }
}

/// <summary>
/// The work queue (brief §8.10). The canonical URL is the unique key, so a page can't be queued twice. Items of
/// one group (all pages of a topic) run back-to-back.
/// </summary>
public sealed class WorkQueue
{
    public const int MaxAttempts = 5;

    private readonly SqliteConnection _c;
    private readonly ForumUrls _urls;
    private readonly IClock _clock;

    public WorkQueue(Archive archive, ForumUrls urls, IClock? clock = null)
    {
        _c = archive.Connection;
        _urls = urls;
        _clock = clock ?? SystemClock.Instance;
    }

    private string Now => Iso.Utc(_clock.UtcNow);

    public static string GroupFor(Request r) => r.Kind switch
    {
        Kind.Topic or Kind.TopicMsg => $"topic:{r.Id:D10}",
        Kind.Board => $"board:{r.Id:D10}",
        Kind.Profile => $"member:{r.Id:D10}",
        Kind.MemberList => "mlist",
        Kind.Avatar => "avatar",
        Kind.Feed => "feed",
        _ => r.Kind.Name(),
    };

    public static long SeqFor(Request r) => r.Kind switch
    {
        Kind.Topic or Kind.Board or Kind.MemberList => r.Start ?? 0,
        _ => 0,
    };

    /// <summary>Insert-or-ignore. Returns true when the item is new.</summary>
    public bool Add(Request req, int priority, string? group = null, long? seq = null)
    {
        var url = _urls.UrlFor(req);
        var n = _c.Exec("""
            INSERT OR IGNORE INTO work_queue(kind, req_id, req_start, req_msg, req_url, url, priority, group_key, seq, status, created_at, updated_at)
            VALUES ($k, $id, $st, $msg, $ru, $url, $p, $g, $seq, 'pending', $t, $t)
            """,
            ("$k", req.Kind.Name()), ("$id", req.Id), ("$st", req.Start), ("$msg", req.Msg), ("$ru", req.Url), ("$url", url),
            ("$p", priority), ("$g", group ?? GroupFor(req)), ("$seq", seq ?? SeqFor(req)), ("$t", Now));
        return n > 0;
    }

    /// <summary>
    /// Adds the item, or resets a finished one to pending (attempts 0, next_due cleared) with the new priority.
    /// Never touches an item in progress. Returns true when the item is now pending because of this call.
    /// </summary>
    public bool Requeue(Request req, int priority, string? group = null, long? seq = null)
    {
        if (Add(req, priority, group, seq)) return true;
        return _c.Exec("""
            UPDATE work_queue SET status = 'pending', attempts = 0, next_due = NULL, last_error = NULL, priority = $p,
                group_key = $g, seq = $seq, updated_at = $t
            WHERE url = $url AND status NOT IN ('pending', 'in_progress')
            """,
            ("$url", _urls.UrlFor(req)), ("$p", priority), ("$g", group ?? GroupFor(req)), ("$seq", seq ?? SeqFor(req)), ("$t", Now)) > 0;
    }

    /// <summary>
    /// Queues the item unless it is already pending or was fetched at or after <paramref name="since"/> (a walk's start):
    /// within one walk nothing is fetched twice, and a resumed walk skips what it already has.
    /// </summary>
    public bool Fresh(Request req, int priority, string since, string? group = null, long? seq = null)
    {
        if (Add(req, priority, group, seq)) return true;
        return _c.Exec("""
            UPDATE work_queue SET status = 'pending', attempts = 0, next_due = NULL, last_error = NULL, priority = $p,
                group_key = $g, seq = $seq, updated_at = $t
            WHERE url = $url AND status NOT IN ('pending', 'in_progress') AND (last_fetched IS NULL OR last_fetched < $since)
            """,
            ("$url", _urls.UrlFor(req)), ("$p", priority), ("$g", group ?? GroupFor(req)), ("$seq", seq ?? SeqFor(req)), ("$t", Now),
            ("$since", since)) > 0;
    }

    private const string Columns = """
        id, kind, req_id, req_start, req_msg, req_url, url, priority, group_key, seq, status, attempts, last_error,
        last_fetched, last_verified, next_due, last_raw_id
        """;

    private static Request ToRequest(string kind, long? id, long? start, long? msg, string? url) => KindNames.Parse(kind) switch
    {
        Kind.Robots => Request.Robots(),
        Kind.BoardIndex => Request.BoardIndex(),
        Kind.Board => Request.Board(id!.Value, start ?? 0),
        Kind.Topic => Request.Topic(id!.Value, start ?? 0),
        Kind.TopicMsg => Request.TopicMsg(id!.Value, msg!.Value),
        Kind.Profile => Request.Profile(id!.Value),
        Kind.MemberList => Request.MemberList(start ?? 0),
        Kind.Avatar => Request.Avatar(url!),
        Kind.Feed => Request.Feed(id),
        var k => throw new InvalidDataException($"a {k.Name()} request can't be queued"),
    };

    private static WorkItem Read(SqliteDataReader r) => new()
    {
        Id = r.GetInt64(0),
        Request = ToRequest(r.GetString(1), r.NullableLong(2), r.NullableLong(3), r.NullableLong(4), r.NullableString(5)),
        Url = r.GetString(6), Priority = r.GetInt32(7), GroupKey = r.NullableString(8), Seq = r.GetInt64(9), Status = r.GetString(10),
        Attempts = r.GetInt32(11), LastError = r.NullableString(12), LastFetched = r.NullableString(13), LastVerified = r.NullableString(14),
        NextDue = r.NullableString(15), LastRawId = r.NullableLong(16),
    };

    public WorkItem? Get(long id) => Query("WHERE id = $id", ("$id", id)).FirstOrDefault();
    public WorkItem? ByUrl(string url) => Query("WHERE url = $u", ("$u", url)).FirstOrDefault();
    public WorkItem? For(Request r) => ByUrl(_urls.UrlFor(r));

    public List<WorkItem> Query(string tail, params (string, object?)[] args)
    {
        var list = new List<WorkItem>();
        using var cmd = _c.Cmd($"SELECT {Columns} FROM work_queue {tail}", args);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(Read(r));
        return list;
    }

    /// <summary>The next pending item that is due, marked in_progress and committed.</summary>
    public WorkItem? Claim()
    {
        return _c.Tx(() =>
        {
            var item = Query("""
                WHERE status = 'pending' AND (next_due IS NULL OR next_due <= $now)
                ORDER BY priority, group_key, seq, id LIMIT 1
                """, ("$now", Now)).FirstOrDefault();
            if (item is null) return null;
            _c.Exec("UPDATE work_queue SET status = 'in_progress', updated_at = $t WHERE id = $id", ("$t", Now), ("$id", item.Id));
            return item with { Status = QStatus.InProgress };
        });
    }

    /// <summary>Done and not_found also set last_verified.</summary>
    public void Finish(WorkItem item, string status, long? rawId, string? error = null)
    {
        var verified = status is QStatus.Done or QStatus.NotFound;
        _c.Exec("""
            UPDATE work_queue SET status = $s, last_raw_id = coalesce($raw, last_raw_id), last_error = $e,
                last_fetched = CASE WHEN $raw IS NULL THEN last_fetched ELSE $t END,
                last_verified = CASE WHEN $v THEN $t ELSE last_verified END, next_due = NULL, updated_at = $t
            WHERE id = $id
            """, ("$s", status), ("$raw", rawId), ("$e", error), ("$t", Now), ("$v", verified ? 1 : 0), ("$id", item.Id));
    }

    /// <summary>Attempts + 1 and due again after the delay; failed at 5 attempts. Returns the new status.</summary>
    public string RetryLater(WorkItem item, string error, TimeSpan delay, long? rawId = null)
    {
        var attempts = item.Attempts + 1;
        var status = attempts >= MaxAttempts ? QStatus.Failed : QStatus.Pending;
        _c.Exec("""
            UPDATE work_queue SET status = $s, attempts = $a, last_error = $e, next_due = $due,
                last_raw_id = coalesce($raw, last_raw_id), last_fetched = CASE WHEN $raw IS NULL THEN last_fetched ELSE $t END, updated_at = $t
            WHERE id = $id
            """, ("$s", status), ("$a", attempts), ("$e", error), ("$due", status == QStatus.Pending ? Iso.Utc(_clock.UtcNow + delay) : null),
            ("$raw", rawId), ("$t", Now), ("$id", item.Id));
        return status;
    }

    /// <summary>Back to pending without counting an attempt (e.g. after a re-login).</summary>
    public void Release(WorkItem item) =>
        _c.Exec("UPDATE work_queue SET status = 'pending', updated_at = $t WHERE id = $id AND status = 'in_progress'", ("$t", Now), ("$id", item.Id));

    /// <summary>At run start and end: in_progress → pending. At most the page in flight is lost.</summary>
    public int Recover() => _c.Exec("UPDATE work_queue SET status = 'pending', updated_at = $t WHERE status = 'in_progress'", ("$t", Now));

    /// <summary>parse_failed (or failed) items back to pending, e.g. `--retry-failed`.</summary>
    public int RequeueStatus(string status) =>
        _c.Exec("UPDATE work_queue SET status = 'pending', attempts = 0, next_due = NULL, updated_at = $t WHERE status = $s", ("$t", Now), ("$s", status));

    public Dictionary<string, long> Counts()
    {
        var d = new Dictionary<string, long>(StringComparer.Ordinal);
        using var cmd = _c.Cmd("SELECT status, count(*) FROM work_queue GROUP BY status");
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = r.GetInt64(1);
        return d;
    }

    /// <summary>kind → status → count, for live displays.</summary>
    public Dictionary<string, Dictionary<string, long>> CountsByKind()
    {
        var d = new Dictionary<string, Dictionary<string, long>>(StringComparer.Ordinal);
        using var cmd = _c.Cmd("SELECT kind, status, count(*) FROM work_queue GROUP BY kind, status");
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            if (!d.TryGetValue(r.GetString(0), out var s)) d[r.GetString(0)] = s = new(StringComparer.Ordinal);
            s[r.GetString(1)] = r.GetInt64(2);
        }
        return d;
    }

    public long PendingCount => _c.Long("SELECT count(*) FROM work_queue WHERE status = 'pending'");

    /// <summary>Pending items that aren't due yet (set aside for a retry).</summary>
    public long WaitingCount => _c.Long("SELECT count(*) FROM work_queue WHERE status = 'pending' AND next_due IS NOT NULL AND next_due > $now", ("$now", Now));

    public string? NextDueAt => _c.Scalar("SELECT min(next_due) FROM work_queue WHERE status = 'pending' AND next_due > $now", ("$now", Now)) as string;

    public override string ToString() => string.Join(", ", Counts().Select(kv => string.Create(CultureInfo.InvariantCulture, $"{kv.Key} {kv.Value}")));
}
