using System.Text.Json;
using Microsoft.Data.Sqlite;
using Paperwasp.Net;
using Paperwasp.Sys;

namespace Paperwasp.Storage;

public sealed record RunInfo(long Id, string Kind, string StartedAt, string? EndedAt, string Status, string? StopReason,
    long Requests, long Bytes, long? Pid, string ToolVersion, string? Notes);

/// <summary>
/// The archive database (brief §8.9, schema §9.2): WAL, synchronous=NORMAL, foreign keys, versioned migrations
/// with a VACUUM INTO backup before each. Milestone 2 holds the bookkeeping (migration 1); content tables follow.
/// </summary>
public sealed class Archive : IDisposable
{
    public static readonly string[] Migrations =
    [
        // 1: bookkeeping
        """
        CREATE TABLE crawl_runs (
            id INTEGER PRIMARY KEY, kind TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT,
            status TEXT NOT NULL, stop_reason TEXT, requests INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
            pid INTEGER, tool_version TEXT NOT NULL, notes TEXT
        );
        CREATE TABLE fetch_log (
            id INTEGER PRIMARY KEY, run_id INTEGER REFERENCES crawl_runs(id), raw_id INTEGER, queue_id INTEGER,
            fetched_at TEXT NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL, kind TEXT NOT NULL,
            status INTEGER NOT NULL, rclass TEXT NOT NULL, reason TEXT, bytes INTEGER NOT NULL, duration REAL,
            etag TEXT, last_modified TEXT
        );
        CREATE INDEX fetch_log_run ON fetch_log(run_id);
        CREATE INDEX fetch_log_url ON fetch_log(url);
        CREATE TABLE work_queue (
            id INTEGER PRIMARY KEY, kind TEXT NOT NULL, req_id INTEGER, req_start INTEGER, req_msg INTEGER,
            req_url TEXT, url TEXT NOT NULL UNIQUE, priority INTEGER NOT NULL DEFAULT 100, group_key TEXT,
            seq INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT, last_fetched TEXT, last_verified TEXT, next_due TEXT, last_raw_id INTEGER,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE INDEX work_queue_next ON work_queue(status, priority, group_key, seq, id)
        """,
        // 2: content (brief §9.2 migrations 2-4 folded into one; every table here is rebuilt by reparse)
        """
        CREATE TABLE categories (id INTEGER PRIMARY KEY, name TEXT NOT NULL, display_order INTEGER,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL);
        CREATE TABLE boards (
            id INTEGER PRIMARY KEY, category_id INTEGER, parent_id INTEGER, collection TEXT NOT NULL,
            name TEXT NOT NULL, description_html TEXT, display_order INTEGER, is_redirect INTEGER NOT NULL DEFAULT 0,
            redirect_clicks INTEGER, index_topics INTEGER, index_posts INTEGER,
            last_post_text TEXT, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, last_raw_id INTEGER,
            missing_status TEXT, missing_since TEXT, missing_run INTEGER);
        CREATE TABLE board_versions (board_id INTEGER NOT NULL, seen_at TEXT NOT NULL, raw_id INTEGER,
            name TEXT, description_html TEXT, category_id INTEGER, parent_id INTEGER);
        CREATE TABLE topics (
            id INTEGER PRIMARY KEY, board_id INTEGER NOT NULL, collection TEXT NOT NULL, subject TEXT NOT NULL,
            starter_id INTEGER, starter_name TEXT, replies INTEGER, views INTEGER,
            is_sticky INTEGER, is_locked INTEGER, has_poll INTEGER, is_moved INTEGER, moved_to INTEGER,
            first_msg_id INTEGER, last_msg_id INTEGER, last_post_text TEXT, created_utc TEXT,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, last_listing_raw_id INTEGER,
            missing_status TEXT, missing_since TEXT, missing_run INTEGER);
        CREATE INDEX topics_board ON topics(board_id);
        CREATE TABLE topic_versions (topic_id INTEGER NOT NULL, seen_at TEXT NOT NULL, raw_id INTEGER,
            subject TEXT, board_id INTEGER);
        CREATE TABLE redirects (from_topic INTEGER PRIMARY KEY, to_topic INTEGER NOT NULL, location TEXT,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, raw_id INTEGER);
        CREATE TABLE members (id INTEGER PRIMARY KEY, name TEXT NOT NULL, first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL, position TEXT, registered_on TEXT, website_url TEXT, post_count INTEGER,
            listed_raw_id INTEGER);
        CREATE TABLE member_observations (id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL, seen_at TEXT NOT NULL,
            raw_id INTEGER, name TEXT, group_name TEXT, post_group TEXT, title TEXT, post_count INTEGER,
            avatar_url TEXT, blurb TEXT, custom_json TEXT);
        CREATE INDEX member_observations_member ON member_observations(member_id, id);
        CREATE TABLE signatures (member_id INTEGER NOT NULL, sig_hash TEXT NOT NULL, html TEXT NOT NULL,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, PRIMARY KEY (member_id, sig_hash));
        CREATE TABLE posts (
            msg_id INTEGER PRIMARY KEY, topic_id INTEGER NOT NULL, board_id INTEGER, collection TEXT,
            position INTEGER, approved INTEGER NOT NULL, author_id INTEGER, author_name TEXT NOT NULL,
            posted_utc TEXT NOT NULL, posted_text TEXT NOT NULL, posted_ambiguous INTEGER NOT NULL,
            version INTEGER NOT NULL, content_hash TEXT NOT NULL, likes INTEGER NOT NULL, liked_by_me INTEGER NOT NULL,
            is_ignored INTEGER NOT NULL, signature_hash TEXT, missing_status TEXT, missing_since TEXT, missing_run INTEGER,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, last_raw_id INTEGER);
        CREATE INDEX posts_topic ON posts(topic_id, position);
        CREATE INDEX posts_author ON posts(author_id);
        CREATE INDEX posts_missing ON posts(missing_status) WHERE missing_status IS NOT NULL;
        CREATE TABLE post_versions (
            msg_id INTEGER NOT NULL, version INTEGER NOT NULL, content_hash TEXT NOT NULL, change_kind TEXT NOT NULL,
            seen_at TEXT NOT NULL, raw_id INTEGER, parser_version TEXT NOT NULL, subject TEXT NOT NULL,
            body_html TEXT NOT NULL, body_text TEXT NOT NULL, body_text_noquotes TEXT NOT NULL,
            edit_utc TEXT, edit_text TEXT, edit_by TEXT, edit_reason TEXT, edit_ambiguous INTEGER,
            PRIMARY KEY (msg_id, version));
        CREATE TABLE post_locations (msg_id INTEGER NOT NULL, topic_id INTEGER NOT NULL, board_id INTEGER,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, PRIMARY KEY (msg_id, topic_id));
        CREATE TABLE quotes (msg_id INTEGER NOT NULL, version INTEGER NOT NULL, seq INTEGER NOT NULL,
            depth INTEGER NOT NULL, header TEXT NOT NULL, author TEXT, link_kind TEXT, quoted_msg_id INTEGER,
            quoted_topic_id INTEGER, quoted_member_id INTEGER, time_utc TEXT, time_text TEXT, time_ambiguous INTEGER,
            PRIMARY KEY (msg_id, version, seq));
        CREATE INDEX quotes_quoted ON quotes(quoted_msg_id);
        CREATE TABLE post_links (msg_id INTEGER NOT NULL, version INTEGER NOT NULL, seq INTEGER NOT NULL,
            href TEXT NOT NULL, text TEXT, kind TEXT NOT NULL, target_id INTEGER, PRIMARY KEY (msg_id, version, seq));
        CREATE TABLE post_media (msg_id INTEGER NOT NULL, version INTEGER NOT NULL, seq INTEGER NOT NULL,
            kind TEXT NOT NULL, url TEXT NOT NULL, PRIMARY KEY (msg_id, version, seq));
        CREATE TABLE post_mentions (msg_id INTEGER NOT NULL, version INTEGER NOT NULL, seq INTEGER NOT NULL,
            member_id INTEGER, name TEXT, PRIMARY KEY (msg_id, version, seq));
        CREATE TABLE attachments (attach_id INTEGER PRIMARY KEY, msg_id INTEGER NOT NULL, name TEXT NOT NULL,
            size_text TEXT NOT NULL, size_bytes INTEGER, width INTEGER, height INTEGER, is_image INTEGER NOT NULL,
            thumb_id INTEGER, count_kind TEXT, count INTEGER, inline INTEGER NOT NULL DEFAULT 0,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL);
        CREATE INDEX attachments_msg ON attachments(msg_id);
        CREATE TABLE member_profiles (member_id INTEGER PRIMARY KEY, name TEXT NOT NULL, version INTEGER NOT NULL,
            post_count INTEGER, last_active_text TEXT, last_active_utc TEXT, age TEXT, online INTEGER,
            fetched_at TEXT NOT NULL, raw_id INTEGER NOT NULL);
        CREATE TABLE member_versions (member_id INTEGER NOT NULL, version INTEGER NOT NULL, content_hash TEXT NOT NULL,
            seen_at TEXT NOT NULL, raw_id INTEGER NOT NULL, name TEXT NOT NULL, position TEXT, avatar_url TEXT,
            website_url TEXT, website_title TEXT, personal_text TEXT, location TEXT, language TEXT,
            registered_text TEXT, registered_utc TEXT, custom_json TEXT, signature_html TEXT,
            PRIMARY KEY (member_id, version));
        CREATE TABLE avatars (url TEXT PRIMARY KEY, status TEXT NOT NULL, body_sha256 TEXT, bytes INTEGER,
            content_type TEXT, etag TEXT, last_modified TEXT, first_fetched_at TEXT NOT NULL,
            last_fetched_at TEXT NOT NULL, raw_id INTEGER NOT NULL);
        CREATE TABLE missing_events (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key INTEGER NOT NULL,
            status TEXT NOT NULL, at TEXT NOT NULL, raw_id INTEGER, run_id INTEGER, note TEXT);
        CREATE INDEX missing_events_key ON missing_events(kind, key);
        CREATE TABLE missing_holds (run_id INTEGER PRIMARY KEY, reason TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE sync_state (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE extract_state (key TEXT PRIMARY KEY, value TEXT)
        """,
        // 3: listing pages seen per run, for "a topic absent from a complete walk is missing" (D26; rebuilt by reparse)
        """
        CREATE TABLE listing_walks (run_id INTEGER NOT NULL, board_id INTEGER NOT NULL, start INTEGER NOT NULL,
            last_start INTEGER NOT NULL, topics TEXT NOT NULL, raw_id INTEGER NOT NULL, PRIMARY KEY (run_id, board_id, start))
        """,
        // 4: indexes for reader queries (home, footer, board/newest posts) and sync mass-change check
        """
        CREATE INDEX IF NOT EXISTS posts_board ON posts(board_id, posted_utc);
        CREATE INDEX IF NOT EXISTS posts_posted ON posts(posted_utc DESC, msg_id DESC);
        CREATE INDEX IF NOT EXISTS posts_last_raw ON posts(last_raw_id);
        CREATE INDEX IF NOT EXISTS posts_last_seen ON posts(last_seen_at);
        CREATE INDEX IF NOT EXISTS post_versions_raw ON post_versions(raw_id)
        """,
    ];

    /// <summary>The schema version from which the content tables exist (read-only checks before a run migrates).</summary>
    public const int ContentVersion = 2;

    /// <summary>Emptied and rebuilt by reparse (brief §9.2). crawl_runs, fetch_log, work_queue, missing_holds and sync_state are kept.</summary>
    public static readonly string[] ContentTables =
    [
        "categories", "boards", "board_versions", "topics", "topic_versions", "redirects", "members", "member_observations", "signatures",
        "posts", "post_versions", "post_locations", "quotes", "post_links", "post_media", "post_mentions", "attachments",
        "member_profiles", "member_versions", "avatars", "missing_events", "listing_walks", "extract_state",
    ];

    private readonly IClock _clock;
    public SqliteConnection Connection { get; }
    public string Path { get; }

    public Archive(string path, IClock? clock = null)
    {
        Path = path;
        _clock = clock ?? SystemClock.Instance;
        Connection = Db.Open(path);
        Db.Migrate(Connection, path, Migrations, () => _clock.UtcNow);
    }

    public void Dispose() => Connection.Dispose();

    private string Now => Iso.Utc(_clock.UtcNow);

    // ---- runs ------------------------------------------------------------------------------------------

    public long StartRun(string kind, object? notes = null, int? pid = null) =>
        Connection.Tx(() =>
        {
            Connection.Exec("INSERT INTO crawl_runs(kind, started_at, status, pid, tool_version, notes) VALUES ($k, $t, 'running', $p, $v, $n)",
                ("$k", kind), ("$t", Now), ("$p", pid ?? Environment.ProcessId), ("$v", RawStore.ToolVersion),
                ("$n", notes is null ? null : JsonSerializer.Serialize(notes)));
            return Connection.Long("SELECT last_insert_rowid()");
        });

    /// <summary>Ends a run; requests and bytes come from fetch_log.</summary>
    public void EndRun(long runId, string status, string? reason, object? notes = null)
    {
        Connection.Exec("""
            UPDATE crawl_runs SET ended_at = $t, status = $s, stop_reason = $r,
                requests = (SELECT count(*) FROM fetch_log WHERE run_id = $id),
                bytes = (SELECT coalesce(sum(bytes), 0) FROM fetch_log WHERE run_id = $id),
                notes = coalesce($n, notes)
            WHERE id = $id
            """, ("$t", Now), ("$s", status), ("$r", reason), ("$id", runId), ("$n", notes is null ? null : JsonSerializer.Serialize(notes)));
    }

    /// <summary>A run left "running" by a process that no longer exists becomes "interrupted".</summary>
    public int CloseAbandonedRuns(Func<int, bool>? alive = null)
    {
        alive ??= RunLock.ProcessAlive;
        var ids = new List<long>();
        using (var cmd = Connection.Cmd("SELECT id, pid FROM crawl_runs WHERE status = 'running'"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                if (r.IsDBNull(1) || !alive((int)r.GetInt64(1)))
                    ids.Add(r.GetInt64(0));
        foreach (var id in ids) EndRun(id, "interrupted", "the process ended without closing the run");
        return ids.Count;
    }

    public RunInfo? Run(long id) => Runs($"WHERE id = {id}").FirstOrDefault();

    public List<RunInfo> RecentRuns(int n = 10) => Runs($"ORDER BY id DESC LIMIT {n}");

    private List<RunInfo> Runs(string tail)
    {
        var list = new List<RunInfo>();
        using var cmd = Connection.Cmd($"SELECT id, kind, started_at, ended_at, status, stop_reason, requests, bytes, pid, tool_version, notes FROM crawl_runs {tail}");
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new RunInfo(r.GetInt64(0), r.GetString(1), r.GetString(2), r.NullableString(3), r.GetString(4), r.NullableString(5),
                r.GetInt64(6), r.GetInt64(7), r.NullableLong(8), r.GetString(9), r.NullableString(10)));
        return list;
    }

    // ---- fetch log -------------------------------------------------------------------------------------

    /// <summary>One row per exchange, after its raw response is committed.</summary>
    public long LogFetch(long? runId, long rawId, long? queueId, StoredResponse s, FetchResult r)
    {
        Connection.Exec("""
            INSERT INTO fetch_log(run_id, raw_id, queue_id, fetched_at, method, url, kind, status, rclass, reason, bytes, duration, etag, last_modified)
            VALUES ($run, $raw, $q, $at, $m, $url, $k, $st, $cl, $why, $b, $d, $etag, $lm)
            """,
            ("$run", runId), ("$raw", rawId), ("$q", queueId), ("$at", s.FetchedAt), ("$m", s.Method), ("$url", s.Url),
            ("$k", s.Kind), ("$st", s.Status), ("$cl", s.RClass), ("$why", s.Reason), ("$b", r.Body.Length), ("$d", s.Duration),
            ("$etag", r.Headers.GetValueOrDefault("etag")), ("$lm", r.Headers.GetValueOrDefault("last-modified")));
        return Connection.Long("SELECT last_insert_rowid()");
    }

    public long FetchCount(long? runId = null) =>
        runId is { } id ? Connection.Long("SELECT count(*) FROM fetch_log WHERE run_id = $r", ("$r", id)) : Connection.Long("SELECT count(*) FROM fetch_log");

    public void VacuumInto(string path) => Connection.Exec("VACUUM INTO $p", ("$p", path));
}

/// <summary>
/// The response hook used for every run: each exchange goes to the raw store (committed), then to fetch_log.
/// Exactly one recorder may be attached to a fetcher (lesson 12: a bug once recorded each exchange twice).
/// </summary>
public sealed class Recorder : IResponseHook
{
    private readonly RawStore _raw;
    private readonly Archive _archive;

    public long? RunId { get; set; }
    public long? QueueId { get; set; }
    /// <summary>Raw ids recorded since the last <see cref="TakeRecorded"/>.</summary>
    private readonly List<long> _recent = [];
    public long? LastRawId { get; private set; }
    public long Count { get; private set; }

    public Recorder(RawStore raw, Archive archive)
    {
        _raw = raw;
        _archive = archive;
        raw.AttachWriter(this);
    }

    public void Record(FetchResult result)
    {
        var id = _raw.Put(result, RunId);
        var stored = _raw.Get(id)!;
        _archive.LogFetch(RunId, id, QueueId, stored, result);
        LastRawId = id;
        _recent.Add(id);
        Count++;
    }

    public List<long> TakeRecorded()
    {
        var l = _recent.ToList();
        _recent.Clear();
        return l;
    }
}
