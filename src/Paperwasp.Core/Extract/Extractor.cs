using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Paperwasp.Checks;
using Paperwasp.Config;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Extract;

public sealed record ExtractStats(long Applied, long Skipped, long Failed, long LastRawId, IReadOnlyDictionary<string, long> ByKind,
    IReadOnlyList<string> Failures, bool Rebuilt)
{
    /// <summary>Runs the circuit breaker held during this extraction ("run N: reason").</summary>
    public IReadOnlyList<string> NewHolds { get; init; } = [];
}

/// <summary>A run's pages would mark too much missing at once: roll back, hold the run, rebuild.</summary>
internal sealed class HoldNeeded(long runId, string reason) : Exception(reason)
{
    public long RunId { get; } = runId;
}

/// <summary>
/// Builds the content tables from the raw store (brief §8.14, D39): every stored response in fetch order, each inside a
/// SAVEPOINT that is rolled back if the page doesn't parse (counted as failed). Tables are a pure function of the raw
/// store, the parser versions and the held runs, so <see cref="Reparse"/> rebuilds them exactly and <see cref="CatchUp"/>
/// applies only responses stored since. Class 1 is decided again at replay: pages labelled unexpected are retried with
/// today's parsers.
/// Missing detection (D51, D26): posts absent from a topic page where they should be, topics absent from a complete
/// listing walk or answered "not found", boards absent from the board index are first suspected, then confirmed when
/// a later run agrees; seen again anywhere, they reappear. Circuit breaker: a run whose pages would newly suspect more
/// than max_missing_posts posts, max_missing_topics topics or any board is held (missing_holds): its pages then mark
/// nothing missing until `sync --release-hold`.
/// </summary>
public sealed class Extractor
{
    public const string Own = "extract-cs3";
    public static readonly string Version = string.Join('+', Own, BoardIndexParser.Version, BoardPageParser.Version, TopicStructure.Version,
        PostsParser.Version, MembersParser.Version);

    private static readonly string[] Kinds = ["board_index", "board", "topic", "topic_msg", "member_list", "profile", "avatar"];

    private readonly AppConfig _cfg;
    private readonly SqliteConnection _c;
    private readonly RawStore _raw;
    private readonly PostsParser _posts;
    private readonly TimeParser _times;
    private readonly int _failureLimit;

    public Extractor(AppConfig cfg, Archive archive, RawStore raw, int failureLimit = 50)
    {
        _cfg = cfg;
        _c = archive.Connection;
        _raw = raw;
        _times = TimeParser.For(cfg);
        _posts = new PostsParser(cfg.Forum.BaseUrl, _times);
        _failureLimit = failureLimit;
    }

    // ---- state -----------------------------------------------------------------------------------------

    private string? State(string key) => _c.Scalar("SELECT value FROM extract_state WHERE key = $k", ("$k", key)) as string;

    private void SetState(string key, string? value) =>
        _c.Exec("INSERT INTO extract_state(key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value", ("$k", key), ("$v", value));

    public long LastRawId => long.TryParse(State("last_raw_id"), CultureInfo.InvariantCulture, out var v) ? v : 0;

    // ---- entry points ----------------------------------------------------------------------------------

    /// <summary>Empties every content table and applies every stored response from the start, in one transaction.</summary>
    public ExtractStats Reparse(Action<long>? progress = null) => Guarded(full: true, () =>
    {
        foreach (var t in Archive.ContentTables) _c.Exec($"DELETE FROM {t}");
        return ApplyFrom(0, progress, rebuilt: true);
    });

    /// <summary>Applies responses stored since the last extraction; a different parser version rebuilds everything.</summary>
    public ExtractStats CatchUp(Action<long>? progress = null)
    {
        if (State("parser_version") != Version) return Reparse(progress);
        return Guarded(full: false, () => ApplyFrom(LastRawId, progress, rebuilt: false));
    }

    /// <summary>Runs held by the circuit breaker: their pages mark nothing missing.</summary>
    public static HashSet<long> Holds(SqliteConnection c)
    {
        var set = new HashSet<long>();
        using var cmd = c.Cmd("SELECT run_id FROM missing_holds");
        using var r = cmd.ExecuteReader();
        while (r.Read()) set.Add(r.GetInt64(0));
        return set;
    }

    private HashSet<long> _holds = [];

    /// <summary>
    /// One extraction pass in a transaction; if a run's pages newly suspect too much, the pass is rolled back, the run
    /// held, and the pass done again (D51 circuit breaker).
    /// </summary>
    private ExtractStats Guarded(bool full, Func<ExtractStats> pass)
    {
        var held = new List<string>();
        for (var attempt = 0; ; attempt++)
        {
            _holds = Holds(_c);
            var before = full ? 0 : _c.Long("SELECT coalesce(max(id), 0) FROM missing_events");
            try
            {
                return _c.Tx(() =>
                {
                    var st = pass();
                    if (Breach(before) is { } b) throw new HoldNeeded(b.Run, b.Reason);
                    return st with { NewHolds = held };
                });
            }
            catch (HoldNeeded h) when (attempt < 50)
            {
                _c.Exec("INSERT OR IGNORE INTO missing_holds(run_id, reason, created_at) VALUES ($r, $why, $t)",
                    ("$r", h.RunId), ("$why", h.Message), ("$t", Iso.Utc(DateTimeOffset.UtcNow)));
                held.Add($"run {h.RunId}: {h.Message}");
            }
        }
    }

    /// <summary>sync_state key: runs whose hold the owner released (`sync --release-hold`); the breaker never holds them again.</summary>
    public const string ReleasedKey = "released_holds";

    public static HashSet<long> Released(SqliteConnection c) =>
        (c.Scalar("SELECT value FROM sync_state WHERE key = $k", ("$k", ReleasedKey)) as string ?? "")
        .Split(',', StringSplitOptions.RemoveEmptyEntries).Select(x => long.Parse(x, CultureInfo.InvariantCulture)).ToHashSet();

    /// <summary>Releases a held run: it may mark posts missing again. False when it wasn't held. The caller rebuilds.</summary>
    public static bool Release(SqliteConnection c, long run)
    {
        if (c.Exec("DELETE FROM missing_holds WHERE run_id = $r", ("$r", run)) == 0) return false;
        var set = Released(c);
        set.Add(run);
        c.Exec("INSERT INTO sync_state(key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("$k", ReleasedKey), ("$v", string.Join(",", set.Order())));
        return true;
    }

    /// <summary>The first run whose pages newly suspected more than the limits allow in this pass, or null.</summary>
    private (long Run, string Reason)? Breach(long afterEvent)
    {
        var released = Released(_c);
        using var cmd = _c.Cmd("""
            SELECT run_id, kind, count(DISTINCT key) FROM missing_events WHERE id > $e AND status = 'suspected' AND run_id IS NOT NULL
            GROUP BY run_id, kind ORDER BY run_id, kind
            """, ("$e", afterEvent));
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var (run, kind, n) = (r.GetInt64(0), r.GetString(1), r.GetInt64(2));
            if (released.Contains(run)) continue;
            var limit = kind switch { "post" => _cfg.Sync.MaxMissingPosts, "topic" => _cfg.Sync.MaxMissingTopics, _ => 0 };
            if (n > limit)
                return (run, $"its pages would newly mark {n} {kind}(s) missing (limit {limit}): probably a change on the forum or a parsing " +
                             "problem, not real deletions; nothing is marked missing from this run until the hold is released");
        }
        return null;
    }

    private ExtractStats ApplyFrom(long afterId, Action<long>? progress, bool rebuilt)
    {
        long applied = 0, skipped = 0, failed = 0, last = afterId, n = 0;
        var byKind = new SortedDictionary<string, long>(StringComparer.Ordinal);
        var failures = new List<string>();
        foreach (var s in _raw.Iterate(afterId, kinds: Kinds))
        {
            last = s.Id;
            if (++n % 1000 == 0) progress?.Invoke(n);
            try
            {
                var did = _c.Savepoint("page", () => Apply(s));
                if (did) { applied++; byKind[s.Kind] = byKind.GetValueOrDefault(s.Kind) + 1; }
                else skipped++;
            }
            catch (UnexpectedStructure e)
            {
                failed++;
                if (failures.Count < _failureLimit) failures.Add($"raw {s.Id} {s.Kind} {s.ReqId}.{s.ReqStart}: {e.Message}");
            }
        }
        last = Math.Max(last, LastRawId);
        SetState("last_raw_id", last.ToString(CultureInfo.InvariantCulture));
        SetState("parser_version", Version);
        var stats = new ExtractStats(applied, skipped, failed, last, byKind, failures, rebuilt);
        SetState(rebuilt ? "last_reparse" : "last_catch_up", JsonSerializer.Serialize(new { stats.Applied, stats.Skipped, stats.Failed, stats.LastRawId }));
        return stats;
    }

    // ---- one response ----------------------------------------------------------------------------------

    /// <summary>Applies one stored response; false when it carries no content. Throws UnexpectedStructure (rolled back).</summary>
    public bool Apply(StoredResponse s)
    {
        var seen = s.FetchedAt;
        if (s.Kind == "avatar") return Avatar(s, seen);
        if (s.Kind is "topic" or "topic_msg" && s.Status is 301 or 302 && s.RClass == "valid") return Redirect(s, seen);
        if (s.Kind is "topic" or "topic_msg" && s.Status is 403 or 404 && s.RClass == "not_found" && s.MemberId == _cfg.Forum.MemberId)
            return TopicGone(s, seen);
        if (s.Status != 200 || s.RClass is not ("valid" or "unexpected") || s.MemberId != _cfg.Forum.MemberId) return false;
        var text = Clean(_raw.Text(s));
        switch (s.Kind)
        {
            case "board_index": BoardIndexPage(BoardIndexParser.Parse(text), s, seen); return true;
            case "board": ListingPage(BoardPageParser.Parse(text, s.ReqId!.Value), s, seen); return true;
            case "topic" or "topic_msg": TopicPage(_posts.Parse(text, s.ReqId!.Value, ParseCheck.ServerDate(s)), s, seen); return true;
            case "member_list": MemberList(MembersParser.ParseList(text, s.ReqStart ?? 0), s, seen); return true;
            case "profile": ProfilePage(MembersParser.ParseProfile(text, s.ReqId!.Value), s, seen); return true;
            default: return false;
        }
    }

    // ---- missing detection (D51) ------------------------------------------------------------------------

    /// <summary>Whether this response may mark anything missing: not from a run the circuit breaker holds.</summary>
    private bool Marks(StoredResponse s) => s.RunId is not { } r || !_holds.Contains(r);

    private static (string Table, string Key) MissingTable(string kind) => kind switch
    {
        "post" => ("posts", "msg_id"),
        "topic" => ("topics", "id"),
        _ => ("boards", "id"),
    };

    private void Event(string kind, long key, string status, StoredResponse s, string seen, string? note = null) =>
        _c.Exec("INSERT INTO missing_events(kind, key, status, at, raw_id, run_id, note) VALUES ($k, $key, $s, $t, $r, $run, $n)",
            ("$k", kind), ("$key", key), ("$s", status), ("$t", seen), ("$r", s.Id), ("$run", s.RunId), ("$n", note));

    /// <summary>Absent where it should be: suspected; already suspected by an earlier run and <paramref name="confirmable"/>: confirmed.</summary>
    private void Absent(string kind, long key, string? status, long? missingRun, bool confirmable, StoredResponse s, string seen, string note)
    {
        var (table, col) = MissingTable(kind);
        if (status is null)
        {
            _c.Exec($"UPDATE {table} SET missing_status = 'suspected', missing_since = $t, missing_run = $r WHERE {col} = $k",
                ("$t", seen), ("$r", s.RunId), ("$k", key));
            Event(kind, key, "suspected", s, seen, note);
        }
        else if (status == "suspected" && confirmable && s.RunId is { } run && missingRun is { } before && before != run)
        {
            _c.Exec($"UPDATE {table} SET missing_status = 'confirmed' WHERE {col} = $k", ("$k", key));
            Event(kind, key, "confirmed", s, seen, note);
        }
    }

    /// <summary>Seen again: a missing mark is cleared (a "reappeared" event).</summary>
    private void Present(string kind, long key, StoredResponse s, string seen)
    {
        var (table, col) = MissingTable(kind);
        if (_c.Scalar($"SELECT missing_status FROM {table} WHERE {col} = $k", ("$k", key)) is not string) return;
        _c.Exec($"UPDATE {table} SET missing_status = NULL, missing_since = NULL, missing_run = NULL WHERE {col} = $k", ("$k", key));
        Event(kind, key, "reappeared", s, seen);
    }

    private List<(long Key, string? Status, long? Run)> MissingCandidates(string sql, params (string, object?)[] args)
    {
        var list = new List<(long, string?, long?)>();
        using var cmd = _c.Cmd(sql, args);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add((r.GetInt64(0), r.NullableString(1), r.NullableLong(2)));
        return list;
    }

    /// <summary>SMF's own "not found"/"off limits" page for a topic: the topic is suspected, then confirmed by a later run.</summary>
    private bool TopicGone(StoredResponse s, string seen)
    {
        if (s.ReqId is not { } tid || !Marks(s)) return false;
        var row = MissingCandidates("SELECT id, missing_status, missing_run FROM topics WHERE id = $id", ("$id", tid));
        if (row.Count == 0) return false;
        Absent("topic", tid, row[0].Status, row[0].Run, confirmable: true, s, seen, $"HTTP {s.Status}: not found or off limits");
        return true;
    }

    /// <summary>
    /// Known approved posts of this topic absent from the page where they would be: between its first and last msg, before
    /// the first on page 1, after the last on the last page, or the msg a topic,T.msgM lookup asked for. Confirmed when an
    /// earlier run suspected them and the topic's count agrees: on the last page start + posts on it, else replies + 1,
    /// must equal the posts still known.
    /// </summary>
    private void MissingPosts(ParsedTopicPage p, StoredResponse s, string seen)
    {
        var tid = p.Structure.TopicId;
        var onPage = p.Posts.Select(x => x.MsgId).ToHashSet();
        var first = onPage.Min();
        var last = onPage.Max();
        var start = p.Structure.Start;
        var isLast = p.Structure.Pagination.CurrentPage >= p.Structure.Pagination.LastPage;
        var asked = s.Kind == "topic_msg" ? s.ReqMsg : null;
        var absent = MissingCandidates("""
            SELECT msg_id, missing_status, missing_run FROM posts
            WHERE topic_id = $t AND approved = 1 AND (missing_status IS NULL OR missing_status = 'suspected') ORDER BY msg_id
            """, ("$t", tid))
            .Where(c => !onPage.Contains(c.Key) && ((c.Key > first && c.Key < last) || (start == 0 && c.Key < first) || (isLast && c.Key > last) || c.Key == asked))
            .ToList();
        if (absent.Count == 0) return;
        foreach (var c in absent.Where(c => c.Status is null))
            Absent("post", c.Key, null, null, false, s, seen, $"not on topic {tid} page at {start}");
        var left = _c.Long("SELECT count(*) FROM posts WHERE topic_id = $t AND missing_status IS NULL", ("$t", tid));
        var expected = isLast ? start + p.Posts.Count : _c.Long("SELECT coalesce(replies, -2) + 1 FROM topics WHERE id = $t", ("$t", tid));
        if (left != expected) return;
        foreach (var c in absent.Where(c => c.Status == "suspected"))
            Absent("post", c.Key, c.Status, c.Run, true, s, seen, $"still not on topic {tid} page at {start}; {left} posts left as the forum counts");
    }

    /// <summary>
    /// A listing page seen in a run; once every page 1..last of the board was seen in that run, known listed topics of the
    /// board that weren't on any of them are absent (suspected; confirmed by a later complete walk).
    /// </summary>
    private void ListingWalk(BoardPage page, StoredResponse s, string seen)
    {
        if (s.RunId is not { } run) return;
        var tpp = _cfg.Forum.TopicsPerPage;
        var start = (long)(page.Pagination.CurrentPage - 1) * tpp;
        var lastStart = (long)(Math.Max(1, page.Pagination.LastPage) - 1) * tpp;
        _c.Exec("""
            INSERT INTO listing_walks(run_id, board_id, start, last_start, topics, raw_id) VALUES ($r, $b, $s, $l, $t, $raw)
            ON CONFLICT(run_id, board_id, start) DO UPDATE SET last_start = excluded.last_start, topics = excluded.topics, raw_id = excluded.raw_id
            """, ("$r", run), ("$b", page.BoardId), ("$s", start), ("$l", lastStart),
            ("$t", JsonSerializer.Serialize(page.Topics.Select(t => t.TopicId))), ("$raw", s.Id));
        if (!Marks(s)) return;
        long seenCount = 0, maxLast = 0;
        using (var cmd = _c.Cmd("SELECT count(*), coalesce(max(last_start), 0) FROM listing_walks WHERE run_id = $r AND board_id = $b", ("$r", run), ("$b", page.BoardId)))
        using (var r = cmd.ExecuteReader())
            if (r.Read()) { seenCount = r.GetInt64(0); maxLast = r.GetInt64(1); }
        if (seenCount < maxLast / tpp + 1) return; // the walk isn't complete in this run (yet)
        var pages = new Dictionary<long, long[]>();
        using (var cmd = _c.Cmd("SELECT start, topics FROM listing_walks WHERE run_id = $r AND board_id = $b", ("$r", run), ("$b", page.BoardId)))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                pages[r.GetInt64(0)] = JsonSerializer.Deserialize<long[]>(r.GetString(1)) ?? [];
        for (var st = 0L; st <= maxLast; st += tpp)
            if (!pages.ContainsKey(st)) return; // gaps in starts: not complete yet
        var listed = pages.Values.SelectMany(x => x).ToHashSet();
        foreach (var c in MissingCandidates("""
                     SELECT id, missing_status, missing_run FROM topics
                     WHERE board_id = $b AND last_listing_raw_id IS NOT NULL AND (missing_status IS NULL OR missing_status = 'suspected')
                     """, ("$b", page.BoardId)).Where(c => !listed.Contains(c.Key)))
            Absent("topic", c.Key, c.Status, c.Run, true, s, seen, $"not on any listing page of board {page.BoardId} in run {run}");
    }

    /// <summary>Raw pages keep invalid UTF-8 bytes; tables get U+FFFD (decoding already did that) and no NULs.</summary>
    private static string Clean(string text) => text.Replace("\0", "�", StringComparison.Ordinal);

    private string Collection(long boardId, long? categoryId)
    {
        var key = boardId.ToString(CultureInfo.InvariantCulture);
        if (_cfg.Collections.Boards.TryGetValue(key, out var b)) return b;
        if (categoryId is { } cat && _cfg.Collections.Categories.TryGetValue(cat.ToString(CultureInfo.InvariantCulture), out var c)) return c;
        return _cfg.Collections.Default;
    }

    // ---- boards ------------------------------------------------------------------------------------------

    private void BoardIndexPage(BoardIndex idx, StoredResponse s, string seen)
    {
        foreach (var cat in idx.Categories)
        {
            _c.Exec("""
                INSERT INTO categories(id, name, display_order, first_seen_at, last_seen_at) VALUES ($id, $n, $o, $t, $t)
                ON CONFLICT(id) DO UPDATE SET name = excluded.name, display_order = excluded.display_order, last_seen_at = excluded.last_seen_at
                """, ("$id", cat.CategoryId), ("$n", cat.Name), ("$o", cat.Order), ("$t", seen));
            foreach (var b in cat.Boards)
            {
                Board(b.BoardId, cat.CategoryId, null, true, b.Name, b.DescriptionHtml, b.Order, b.IsRedirect, b.RedirectClicks, b.Topics, b.Posts,
                    b.LastPostText, s, seen);
                foreach (var ch in b.Children)
                    Board(ch.BoardId, cat.CategoryId, b.BoardId, true, ch.Name, null, null, ch.IsRedirect, null, ch.Topics, ch.Posts, null, s, seen);
            }
        }
        // boards of the categories shown that are no longer on the index: absent (suspected, then confirmed by a later run)
        var onIndex = idx.AllBoards.SelectMany(b => b.Children.Select(c => c.BoardId).Prepend(b.BoardId)).ToHashSet();
        foreach (var id in onIndex) Present("board", id, s, seen);
        if (!Marks(s)) return;
        var cats = string.Join(",", idx.Categories.Select(c => c.CategoryId));
        foreach (var c in MissingCandidates($"""
                     SELECT id, missing_status, missing_run FROM boards
                     WHERE category_id IN ({cats}) AND (missing_status IS NULL OR missing_status = 'suspected')
                     """).Where(c => !onIndex.Contains(c.Key)))
            Absent("board", c.Key, c.Status, c.Run, true, s, seen, "not on the board index");
    }

    /// <summary>Upserts a board; null arguments keep what is stored. A version row when name, description, category or parent change.</summary>
    private void Board(long id, long? category, long? parent, bool parentKnown, string name, string? desc, int? order, bool? redirect, long? clicks,
        long? topics, long? posts, string? lastPost, StoredResponse s, string seen)
    {
        string? oldName = null, oldDesc = null;
        long? oldCat = null, oldParent = null;
        var exists = false;
        using (var cmd = _c.Cmd("SELECT name, description_html, category_id, parent_id FROM boards WHERE id = $id", ("$id", id)))
        using (var r = cmd.ExecuteReader())
            if (r.Read()) { exists = true; oldName = r.GetString(0); oldDesc = r.NullableString(1); oldCat = r.NullableLong(2); oldParent = r.NullableLong(3); }
        var newCat = category ?? oldCat;
        var newParent = parentKnown ? parent : oldParent;
        var newDesc = desc ?? oldDesc;
        if (!exists || oldName != name || oldDesc != newDesc || oldCat != newCat || oldParent != newParent)
            _c.Exec("INSERT INTO board_versions(board_id, seen_at, raw_id, name, description_html, category_id, parent_id) VALUES ($b, $t, $r, $n, $d, $c, $p)",
                ("$b", id), ("$t", seen), ("$r", s.Id), ("$n", name), ("$d", newDesc), ("$c", newCat), ("$p", newParent));
        // a child board takes its parent's category for the collection label
        var collection = Collection(id, newCat);
        _c.Exec("""
            INSERT INTO boards(id, category_id, parent_id, collection, name, description_html, display_order, is_redirect, redirect_clicks,
                index_topics, index_posts, last_post_text, first_seen_at, last_seen_at, last_raw_id)
            VALUES ($id, $c, $p, $col, $n, $d, $o, coalesce($red, 0), $clk, $tp, $ps, $lp, $t, $t, $r)
            ON CONFLICT(id) DO UPDATE SET category_id = excluded.category_id, parent_id = excluded.parent_id, collection = excluded.collection,
                name = excluded.name, description_html = excluded.description_html,
                display_order = coalesce($o, display_order), is_redirect = coalesce($red, is_redirect),
                redirect_clicks = coalesce($clk, redirect_clicks), index_topics = coalesce($tp, index_topics),
                index_posts = coalesce($ps, index_posts), last_post_text = coalesce($lp, last_post_text),
                last_seen_at = excluded.last_seen_at, last_raw_id = excluded.last_raw_id
            """, ("$id", id), ("$c", newCat), ("$p", newParent), ("$col", collection), ("$n", name), ("$d", newDesc), ("$o", order),
            ("$red", redirect is null ? null : redirect.Value ? 1 : 0), ("$clk", clicks), ("$tp", topics), ("$ps", posts), ("$lp", lastPost),
            ("$t", seen), ("$r", s.Id));
    }

    private (long? Category, string Collection)? BoardInfo(long id)
    {
        using var cmd = _c.Cmd("SELECT category_id, collection FROM boards WHERE id = $id", ("$id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? (r.NullableLong(0), r.GetString(1)) : null;
    }

    private void ListingPage(BoardPage page, StoredResponse s, string seen)
    {
        var info = BoardInfo(page.BoardId);
        Board(page.BoardId, null, null, false, page.Name, page.DescriptionHtml, null, null, null, null, null, null, s, seen);
        foreach (var ch in page.ChildBoards)
            Board(ch.BoardId, info?.Category, page.BoardId, true, ch.Name, ch.DescriptionHtml, null, ch.IsRedirect, ch.RedirectClicks, ch.Topics, ch.Posts,
                ch.LastPostText, s, seen);
        var collection = BoardInfo(page.BoardId)!.Value.Collection;
        foreach (var t in page.Topics)
        {
            string? oldSubject = null, oldMissing = null;
            long? oldBoard = null;
            var exists = false;
            using (var cmd = _c.Cmd("SELECT subject, board_id, missing_status FROM topics WHERE id = $id", ("$id", t.TopicId)))
            using (var r = cmd.ExecuteReader())
                if (r.Read()) { exists = true; oldSubject = r.GetString(0); oldBoard = r.GetInt64(1); oldMissing = r.NullableString(2); }
            if (!exists || oldSubject != t.Subject || oldBoard != page.BoardId)
                _c.Exec("INSERT INTO topic_versions(topic_id, seen_at, raw_id, subject, board_id) VALUES ($id, $t, $r, $s, $b)",
                    ("$id", t.TopicId), ("$t", seen), ("$r", s.Id), ("$s", t.Subject), ("$b", page.BoardId));
            _c.Exec("""
                INSERT INTO topics(id, board_id, collection, subject, starter_id, starter_name, replies, views, is_sticky, is_locked, has_poll,
                    is_moved, first_msg_id, last_msg_id, last_post_text, first_seen_at, last_seen_at, last_listing_raw_id)
                VALUES ($id, $b, $col, $s, $sid, $sn, $rep, $v, $st, $lk, $pl, $mv, $f, $l, $lp, $t, $t, $r)
                ON CONFLICT(id) DO UPDATE SET board_id = excluded.board_id, collection = excluded.collection, subject = excluded.subject,
                    starter_id = excluded.starter_id, starter_name = excluded.starter_name, replies = excluded.replies, views = excluded.views,
                    is_sticky = excluded.is_sticky, is_locked = excluded.is_locked, has_poll = excluded.has_poll, is_moved = excluded.is_moved,
                    first_msg_id = excluded.first_msg_id, last_msg_id = excluded.last_msg_id, last_post_text = excluded.last_post_text,
                    last_seen_at = excluded.last_seen_at, last_listing_raw_id = excluded.last_listing_raw_id
                """, ("$id", t.TopicId), ("$b", page.BoardId), ("$col", collection), ("$s", t.Subject), ("$sid", t.Starter?.MemberId),
                ("$sn", t.Starter?.Name), ("$rep", t.Replies), ("$v", t.Views), ("$st", t.IsSticky ? 1 : 0), ("$lk", t.IsLocked ? 1 : 0),
                ("$pl", t.HasPoll ? 1 : 0), ("$mv", t.IsMoved ? 1 : 0), ("$f", t.FirstMsgId), ("$l", t.LastMsgId), ("$lp", t.LastPostTimeText),
                ("$t", seen), ("$r", s.Id));
            // a topic that moved boards takes its known posts along (post_locations keeps where each was seen)
            if (exists && oldBoard != page.BoardId)
                _c.Exec("UPDATE posts SET board_id = $b, collection = $col WHERE topic_id = $id",
                    ("$b", page.BoardId), ("$col", collection), ("$id", t.TopicId));
            if (oldMissing is not null) Present("topic", t.TopicId, s, seen);
        }
        ListingWalk(page, s, seen);
    }

    private bool Redirect(StoredResponse s, string seen)
    {
        var location = s.Header("location");
        if (s.ReqId is not { } from || Links.Topic(location) is not { } to) return false;
        _c.Exec("""
            INSERT INTO redirects(from_topic, to_topic, location, first_seen_at, last_seen_at, raw_id) VALUES ($f, $to, $loc, $t, $t, $r)
            ON CONFLICT(from_topic) DO UPDATE SET to_topic = excluded.to_topic, location = excluded.location, last_seen_at = excluded.last_seen_at,
                raw_id = excluded.raw_id
            """, ("$f", from), ("$to", to.TopicId), ("$loc", location), ("$t", seen), ("$r", s.Id));
        _c.Exec("UPDATE topics SET moved_to = $to, is_moved = 1 WHERE id = $f", ("$to", to.TopicId), ("$f", from));
        return true;
    }

    // ---- topic pages -------------------------------------------------------------------------------------

    private void TopicPage(ParsedTopicPage p, StoredResponse s, string seen)
    {
        var tid = p.Structure.TopicId;
        long boardId;
        string collection;
        string? topicMissing = null;
        using (var cmd = _c.Cmd("SELECT board_id, collection, missing_status FROM topics WHERE id = $id", ("$id", tid)))
        using (var r = cmd.ExecuteReader())
            if (r.Read()) { boardId = r.GetInt64(0); collection = r.GetString(1); topicMissing = r.NullableString(2); }
            else
            {
                // a topic not (yet) seen on a listing, e.g. a moved stub's target: a minimal row
                boardId = p.BoardId ?? 0;
                collection = BoardInfo(boardId)?.Collection ?? _cfg.Collections.Default;
                r.Close();
                _c.Exec("INSERT INTO topics(id, board_id, collection, subject, first_seen_at, last_seen_at) VALUES ($id, $b, $c, $s, $t, $t)",
                    ("$id", tid), ("$b", boardId), ("$c", collection), ("$s", p.Structure.Subject), ("$t", seen));
                _c.Exec("INSERT INTO topic_versions(topic_id, seen_at, raw_id, subject, board_id) VALUES ($id, $t, $r, $s, $b)",
                    ("$id", tid), ("$t", seen), ("$r", s.Id), ("$s", p.Structure.Subject), ("$b", boardId));
            }

        foreach (var post in p.Posts)
        {
            var author = post.Author;
            string? sigHash = null;
            if (author.MemberId is { } mid)
            {
                Member(mid, author.Name, seen);
                Observation(mid, post, s, seen);
                if (post.SignatureHtml is { Length: > 0 } sig)
                {
                    sigHash = Sha(sig);
                    _c.Exec("""
                        INSERT INTO signatures(member_id, sig_hash, html, first_seen_at, last_seen_at) VALUES ($m, $h, $html, $t, $t)
                        ON CONFLICT(member_id, sig_hash) DO UPDATE SET last_seen_at = excluded.last_seen_at
                        """, ("$m", mid), ("$h", sigHash), ("$html", sig), ("$t", seen));
                }
            }
            _c.Exec("""
                INSERT INTO post_locations(msg_id, topic_id, board_id, first_seen_at, last_seen_at) VALUES ($m, $tp, $b, $t, $t)
                ON CONFLICT(msg_id, topic_id) DO UPDATE SET board_id = excluded.board_id, last_seen_at = excluded.last_seen_at
                """, ("$m", post.MsgId), ("$tp", tid), ("$b", boardId), ("$t", seen));

            // versions
            long version = 0;
            string? oldHash = null, oldEditUtc = null, oldEditBy = null, oldMissing = null;
            bool? oldAmbiguous = null;
            using (var cmd = _c.Cmd("""
                SELECT p.version, p.content_hash, v.edit_utc, v.edit_by, p.posted_ambiguous, p.missing_status FROM posts p
                JOIN post_versions v ON v.msg_id = p.msg_id AND v.version = p.version WHERE p.msg_id = $m
                """, ("$m", post.MsgId)))
            using (var r = cmd.ExecuteReader())
                if (r.Read()) { version = r.GetInt64(0); oldHash = r.GetString(1); oldEditUtc = r.NullableString(2); oldEditBy = r.NullableString(3); oldAmbiguous = r.GetInt64(4) != 0; oldMissing = r.NullableString(5); }
            if (oldHash != post.ContentHash)
            {
                var kind = version == 0 ? "first" : (oldEditUtc != post.Edit?.Time.Utc || oldEditBy != post.Edit?.By) ? "edit" : "render";
                version++;
                AddVersion(post, version, kind, s, seen);
            }

            // an ambiguous posted time never overwrites an unambiguous one
            var keepTime = oldAmbiguous == false && post.Posted.Ambiguous;
            _c.Exec("""
                INSERT INTO posts(msg_id, topic_id, board_id, collection, position, approved, author_id, author_name, posted_utc, posted_text,
                    posted_ambiguous, version, content_hash, likes, liked_by_me, is_ignored, signature_hash, first_seen_at, last_seen_at, last_raw_id)
                VALUES ($m, $tp, $b, $col, $pos, $ap, $aid, $an, $pu, $pt, $pa, $v, $h, $lk, $me, $ig, $sh, $t, $t, $r)
                ON CONFLICT(msg_id) DO UPDATE SET topic_id = excluded.topic_id, board_id = excluded.board_id, collection = excluded.collection,
                    position = excluded.position, approved = excluded.approved, author_id = excluded.author_id, author_name = excluded.author_name,
                    posted_utc = CASE WHEN $keep THEN posted_utc ELSE excluded.posted_utc END,
                    posted_text = CASE WHEN $keep THEN posted_text ELSE excluded.posted_text END,
                    posted_ambiguous = CASE WHEN $keep THEN posted_ambiguous ELSE excluded.posted_ambiguous END,
                    version = excluded.version, content_hash = excluded.content_hash, likes = excluded.likes, liked_by_me = excluded.liked_by_me,
                    is_ignored = excluded.is_ignored, signature_hash = excluded.signature_hash, last_seen_at = excluded.last_seen_at,
                    last_raw_id = excluded.last_raw_id
                """, ("$m", post.MsgId), ("$tp", tid), ("$b", boardId), ("$col", collection), ("$pos", post.Counter), ("$ap", post.Approved ? 1 : 0),
                ("$aid", author.MemberId), ("$an", author.Name), ("$pu", post.Posted.Utc), ("$pt", post.Posted.Text), ("$pa", post.Posted.Ambiguous ? 1 : 0),
                ("$v", version), ("$h", post.ContentHash), ("$lk", post.Likes), ("$me", post.LikedByMe ? 1 : 0), ("$ig", post.IsIgnored ? 1 : 0),
                ("$sh", sigHash), ("$t", seen), ("$r", s.Id), ("$keep", keepTime ? 1 : 0));

            var inline = post.Body.InlineAttachments.ToHashSet();
            foreach (var a in post.Attachments)
                _c.Exec("""
                    INSERT INTO attachments(attach_id, msg_id, name, size_text, size_bytes, width, height, is_image, thumb_id, count_kind, count, inline,
                        first_seen_at, last_seen_at)
                    VALUES ($a, $m, $n, $st, $sb, $w, $h, $img, $th, $ck, $c, $in, $t, $t)
                    ON CONFLICT(attach_id) DO UPDATE SET msg_id = excluded.msg_id, name = excluded.name, size_text = excluded.size_text,
                        size_bytes = excluded.size_bytes, width = excluded.width, height = excluded.height, is_image = excluded.is_image,
                        thumb_id = excluded.thumb_id, count_kind = excluded.count_kind, count = excluded.count, inline = excluded.inline,
                        last_seen_at = excluded.last_seen_at
                    """, ("$a", a.AttachId), ("$m", post.MsgId), ("$n", a.Name), ("$st", a.SizeText), ("$sb", a.SizeBytes), ("$w", a.Width),
                    ("$h", a.Height), ("$img", a.IsImage ? 1 : 0), ("$th", a.ThumbId), ("$ck", a.CountKind), ("$c", a.Count),
                    ("$in", inline.Contains(a.AttachId) ? 1 : 0), ("$t", seen));

            if (post.Counter == 0)
                _c.Exec("UPDATE topics SET created_utc = $u WHERE id = $id AND (created_utc IS NULL OR $amb = 0)",
                    ("$u", post.Posted.Utc), ("$id", tid), ("$amb", post.Posted.Ambiguous ? 1 : 0));
            if (oldMissing is not null) Present("post", post.MsgId, s, seen);
        }
        _c.Exec("UPDATE topics SET last_seen_at = $t WHERE id = $id AND last_seen_at < $t", ("$t", seen), ("$id", tid));
        if (topicMissing is not null) Present("topic", tid, s, seen);
        if (Marks(s)) MissingPosts(p, s, seen);
    }

    private void AddVersion(ParsedPost post, long version, string kind, StoredResponse s, string seen)
    {
        var m = post.MsgId;
        _c.Exec("""
            INSERT INTO post_versions(msg_id, version, content_hash, change_kind, seen_at, raw_id, parser_version, subject, body_html, body_text,
                body_text_noquotes, edit_utc, edit_text, edit_by, edit_reason, edit_ambiguous)
            VALUES ($m, $v, $h, $k, $t, $r, $pv, $s, $bh, $bt, $bq, $eu, $et, $eb, $er, $ea)
            """, ("$m", m), ("$v", version), ("$h", post.ContentHash), ("$k", kind), ("$t", seen), ("$r", s.Id), ("$pv", PostsParser.Version),
            ("$s", post.Subject), ("$bh", post.BodyHtml), ("$bt", post.Body.Text), ("$bq", post.Body.TextNoQuotes), ("$eu", post.Edit?.Time.Utc),
            ("$et", post.Edit?.Time.Text), ("$eb", post.Edit?.By), ("$er", post.Edit?.Reason), ("$ea", post.Edit is null ? null : post.Edit.Time.Ambiguous ? 1 : 0));
        foreach (var q in post.Body.Quotes)
            _c.Exec("""
                INSERT INTO quotes(msg_id, version, seq, depth, header, author, link_kind, quoted_msg_id, quoted_topic_id, quoted_member_id,
                    time_utc, time_text, time_ambiguous)
                VALUES ($m, $v, $s, $d, $h, $a, $lk, $qm, $qt, $qu, $tu, $tt, $ta)
                """, ("$m", m), ("$v", version), ("$s", q.Seq), ("$d", q.Depth), ("$h", q.Header), ("$a", q.Author), ("$lk", q.LinkKind),
                ("$qm", q.MsgId), ("$qt", q.TopicId), ("$qu", q.MemberId), ("$tu", q.Time?.Utc), ("$tt", q.Time?.Text),
                ("$ta", q.Time is null ? null : q.Time.Ambiguous ? 1 : 0));
        foreach (var l in post.Body.Links)
            _c.Exec("INSERT INTO post_links(msg_id, version, seq, href, text, kind, target_id) VALUES ($m, $v, $s, $h, $t, $k, $id)",
                ("$m", m), ("$v", version), ("$s", l.Seq), ("$h", l.Href), ("$t", l.Text), ("$k", l.Kind), ("$id", l.TargetId));
        foreach (var x in post.Body.Media)
            _c.Exec("INSERT INTO post_media(msg_id, version, seq, kind, url) VALUES ($m, $v, $s, $k, $u)",
                ("$m", m), ("$v", version), ("$s", x.Seq), ("$k", x.Kind), ("$u", x.Url));
        foreach (var x in post.Body.Mentions)
            _c.Exec("INSERT INTO post_mentions(msg_id, version, seq, member_id, name) VALUES ($m, $v, $s, $id, $n)",
                ("$m", m), ("$v", version), ("$s", x.Seq), ("$id", x.MemberId), ("$n", x.Name));
    }

    // ---- members -----------------------------------------------------------------------------------------

    private void Member(long id, string name, string seen) =>
        _c.Exec("""
            INSERT INTO members(id, name, first_seen_at, last_seen_at) VALUES ($id, $n, $t, $t)
            ON CONFLICT(id) DO UPDATE SET name = excluded.name, last_seen_at = excluded.last_seen_at
            """, ("$id", id), ("$n", name), ("$t", seen));

    /// <summary>Poster details as shown beside a post (the member's current values, D41): a row when they change.</summary>
    private void Observation(long member, ParsedPost p, StoredResponse s, string seen)
    {
        var custom = p.Custom.Count == 0 ? null : JsonSerializer.Serialize(p.Custom.Select(kv => new[] { kv.Key, kv.Value }));
        var now = new object?[] { p.Author.Name, p.Group, p.PostGroup, p.Title, p.PostCount, p.AvatarUrl, p.Blurb, custom };
        using (var cmd = _c.Cmd("""
            SELECT name, group_name, post_group, title, post_count, avatar_url, blurb, custom_json FROM member_observations
            WHERE member_id = $m ORDER BY id DESC LIMIT 1
            """, ("$m", member)))
        using (var r = cmd.ExecuteReader())
            if (r.Read())
            {
                var last = new object?[] { r.NullableString(0), r.NullableString(1), r.NullableString(2), r.NullableString(3), r.NullableLong(4),
                    r.NullableString(5), r.NullableString(6), r.NullableString(7) };
                if (last.SequenceEqual(now)) return;
            }
        _c.Exec("""
            INSERT INTO member_observations(member_id, seen_at, raw_id, name, group_name, post_group, title, post_count, avatar_url, blurb, custom_json)
            VALUES ($m, $t, $r, $n, $g, $pg, $ti, $pc, $av, $bl, $cu)
            """, ("$m", member), ("$t", seen), ("$r", s.Id), ("$n", p.Author.Name), ("$g", p.Group), ("$pg", p.PostGroup), ("$ti", p.Title),
            ("$pc", p.PostCount), ("$av", p.AvatarUrl), ("$bl", p.Blurb), ("$cu", custom));
    }

    private void MemberList(MemberListPage page, StoredResponse s, string seen)
    {
        foreach (var m in page.Rows)
            _c.Exec("""
                INSERT INTO members(id, name, first_seen_at, last_seen_at, position, registered_on, website_url, post_count, listed_raw_id)
                VALUES ($id, $n, $t, $t, $p, $reg, $w, $pc, $r)
                ON CONFLICT(id) DO UPDATE SET name = excluded.name, last_seen_at = excluded.last_seen_at, position = excluded.position,
                    registered_on = excluded.registered_on, website_url = excluded.website_url, post_count = excluded.post_count,
                    listed_raw_id = excluded.listed_raw_id
                """, ("$id", m.MemberId), ("$n", m.Name), ("$t", seen), ("$p", m.Position), ("$reg", m.Registered.Length > 0 ? m.Registered : null),
                ("$w", m.WebsiteUrl), ("$pc", m.PostCount), ("$r", s.Id));
    }

    private void ProfilePage(Profile p, StoredResponse s, string seen)
    {
        var sd = ParseCheck.ServerDate(s);
        string? F(string k) => p.Fields.TryGetValue(k, out var v) && v.Length > 0 ? v : null;
        var registered = F("registered");
        var registeredUtc = registered is null ? null : _times.Parse(registered, sd)?.Utc;
        var custom = p.Custom.Count == 0 ? null : JsonSerializer.Serialize(new SortedDictionary<string, string>(p.Custom.ToDictionary(), StringComparer.Ordinal));
        var stable = new object?[] { p.Name, p.Position, p.AvatarUrl, p.WebsiteUrl, p.WebsiteTitle, F("personal_text"), F("location"), F("language"),
            registered, registeredUtc, custom, p.SignatureHtml };
        var hash = Sha(JsonSerializer.Serialize(stable));
        var version = _c.Long("SELECT coalesce(max(version), 0) FROM member_versions WHERE member_id = $m", ("$m", p.MemberId));
        var lastHash = _c.Scalar("SELECT content_hash FROM member_versions WHERE member_id = $m AND version = $v", ("$m", p.MemberId), ("$v", version)) as string;
        if (lastHash != hash)
        {
            version++;
            _c.Exec("""
                INSERT INTO member_versions(member_id, version, content_hash, seen_at, raw_id, name, position, avatar_url, website_url, website_title,
                    personal_text, location, language, registered_text, registered_utc, custom_json, signature_html)
                VALUES ($m, $v, $h, $t, $r, $n, $p, $av, $wu, $wt, $pt, $loc, $lang, $rt, $ru, $cu, $sig)
                """, ("$m", p.MemberId), ("$v", version), ("$h", hash), ("$t", seen), ("$r", s.Id), ("$n", p.Name), ("$p", p.Position),
                ("$av", p.AvatarUrl), ("$wu", p.WebsiteUrl), ("$wt", p.WebsiteTitle), ("$pt", F("personal_text")), ("$loc", F("location")),
                ("$lang", F("language")), ("$rt", registered), ("$ru", registeredUtc), ("$cu", custom), ("$sig", p.SignatureHtml));
        }
        var lastActive = F("last_active");
        _c.Exec("""
            INSERT INTO member_profiles(member_id, name, version, post_count, last_active_text, last_active_utc, age, online, fetched_at, raw_id)
            VALUES ($m, $n, $v, $pc, $lt, $lu, $age, $on, $t, $r)
            ON CONFLICT(member_id) DO UPDATE SET name = excluded.name, version = excluded.version, post_count = excluded.post_count,
                last_active_text = excluded.last_active_text, last_active_utc = excluded.last_active_utc, age = excluded.age, online = excluded.online,
                fetched_at = excluded.fetched_at, raw_id = excluded.raw_id
            """, ("$m", p.MemberId), ("$n", p.Name), ("$v", version), ("$pc", p.PostCount), ("$lt", lastActive),
            ("$lu", lastActive is null ? null : _times.Parse(lastActive, sd)?.Utc), ("$age", F("age")),
            ("$on", p.Online is null ? null : p.Online.Value ? 1 : 0), ("$t", seen), ("$r", s.Id));
        Member(p.MemberId, p.Name, seen);
        // the profile is at least as new as the member list row it replaces (fetch order)
        _c.Exec("UPDATE members SET position = coalesce($p, position) WHERE id = $m", ("$p", p.Position), ("$m", p.MemberId));
    }

    private bool Avatar(StoredResponse s, string seen)
    {
        var url = s.ReqUrl ?? s.Url;
        string status;
        if (s.Status == 304) status = "ok";
        else if (s.RClass == "not_found") status = "missing";
        else if (s.Status == 200 && s.RClass == "valid" && s.BodySha256 is not null) status = "ok";
        else return false;
        if (s.Status == 304)
        {
            var n = _c.Exec("UPDATE avatars SET last_fetched_at = $t, raw_id = $r WHERE url = $u", ("$t", seen), ("$r", s.Id), ("$u", url));
            return n > 0;
        }
        _c.Exec("""
            INSERT INTO avatars(url, status, body_sha256, bytes, content_type, etag, last_modified, first_fetched_at, last_fetched_at, raw_id)
            VALUES ($u, $s, $sha, $b, $ct, $e, $lm, $t, $t, $r)
            ON CONFLICT(url) DO UPDATE SET status = excluded.status, body_sha256 = coalesce(excluded.body_sha256, body_sha256),
                bytes = coalesce(excluded.bytes, bytes), content_type = coalesce(excluded.content_type, content_type), etag = excluded.etag,
                last_modified = excluded.last_modified, last_fetched_at = excluded.last_fetched_at, raw_id = excluded.raw_id
            """, ("$u", url), ("$s", status), ("$sha", status == "ok" ? s.BodySha256 : null), ("$b", status == "ok" ? s.BodyLen : null),
            ("$ct", s.Header("content-type")), ("$e", s.Header("etag")), ("$lm", s.Header("last-modified")), ("$t", seen), ("$r", s.Id));
        return true;
    }

    private static string Sha(string s) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    // ---- digest --------------------------------------------------------------------------------------------

    /// <summary>
    /// SHA-256 of each content table's rows, sorted by every column (extract_state excluded: it records the run, not the
    /// content). Rows stream through an incremental hash, so a table of any size fits in memory.
    /// </summary>
    public static SortedDictionary<string, string> Digest(SqliteConnection c)
    {
        var d = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var t in Archive.ContentTables.Where(t => t != "extract_state"))
        {
            var pkCols = new List<string>();
            using (var pkCmd = c.Cmd($"SELECT name FROM pragma_table_info('{t}') WHERE pk > 0 ORDER BY pk"))
            using (var pkR = pkCmd.ExecuteReader())
                while (pkR.Read()) pkCols.Add(pkR.GetString(0));
            var order = pkCols.Count > 0
                ? string.Join(", ", pkCols)
                : string.Join(", ", Enumerable.Range(1, (int)c.Long($"SELECT count(*) FROM pragma_table_info('{t}')")));
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long rows = 0;
            var sb = new StringBuilder();
            using (var cmd = c.Cmd($"SELECT * FROM {t} ORDER BY {order}"))
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                {
                    sb.Clear();
                    if (rows++ > 0) sb.Append('\u001e');
                    for (var i = 0; i < r.FieldCount; i++)
                    {
                        if (i > 0) sb.Append('\u001f');
                        sb.Append(r.IsDBNull(i) ? "␀" : Convert.ToString(r.GetValue(i), CultureInfo.InvariantCulture));
                    }
                    hash.AppendData(Encoding.UTF8.GetBytes(sb.ToString()));
                }
            d[t] = $"{rows}:{Convert.ToHexStringLower(hash.GetHashAndReset())}";
        }
        return d;
    }
}
