using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Paperwasp.Storage;

namespace Paperwasp.App;

public sealed record SearchQuery
{
    public string Text { get; init; } = "";
    /// <summary>"words" (whole words, unicode61 with diacritics removed) or "contains" (any substring of 3+ characters, trigram).</summary>
    public string Mode { get; init; } = "words";
    public long? Board { get; init; }
    public long? Topic { get; init; }
    public string? Author { get; init; }
    public string? From { get; init; }
    public string? To { get; init; }
    /// <summary>"relevance" or "newest" / "oldest".</summary>
    public string Order { get; init; } = "relevance";
    public int Page { get; init; } = 1;
    public int PerPage { get; init; } = 25;
}

public sealed record SearchHit(long MsgId, long TopicId, long? BoardId, long? AuthorId, string AuthorName, string PostedUtc, string Subject, string SnippetHtml);

public sealed record SearchResult(long Total, IReadOnlyList<SearchHit> Hits, string? Error);

/// <summary>
/// The full-text index (brief §2.2, §10): its own database, search.sqlite in the data folder, built from the archive's
/// current version of each post (text without quotes) and kept up to date by comparing (msg, version) pairs. Two FTS5
/// tables: "words" (unicode61 remove_diacritics 2: whole words, prefixes with *) and "grams" (trigram: any substring,
/// for chemical names). Both store their own text, so rows are replaced by rowid (= msg id). Rebuildable at any time.
/// </summary>
public sealed class SearchIndex : IDisposable
{
    public const int Schema = 1;
    private readonly SqliteConnection _c;
    public string Path { get; }

    public SearchIndex(string path)
    {
        Path = path;
        _c = Db.Open(path);
        if (_c.UserVersion() != Schema)
        {
            foreach (var t in new[] { "words", "grams", "docs" }) _c.Exec($"DROP TABLE IF EXISTS {t}");
            _c.Exec("""
                CREATE TABLE docs (msg_id INTEGER PRIMARY KEY, version INTEGER NOT NULL, topic_id INTEGER NOT NULL, board_id INTEGER,
                    author_id INTEGER, author_name TEXT NOT NULL, posted_utc TEXT NOT NULL);
                CREATE INDEX docs_board ON docs(board_id, posted_utc);
                CREATE INDEX docs_topic ON docs(topic_id, posted_utc);
                CREATE INDEX docs_author ON docs(author_name COLLATE NOCASE);
                CREATE INDEX docs_posted ON docs(posted_utc);
                CREATE VIRTUAL TABLE words USING fts5(subject, body, tokenize = 'unicode61 remove_diacritics 2');
                CREATE VIRTUAL TABLE grams USING fts5(body, tokenize = 'trigram');
                """);
            _c.Exec($"PRAGMA user_version = {Schema}");
        }
        else
        {
            _c.Exec("CREATE INDEX IF NOT EXISTS docs_topic ON docs(topic_id, posted_utc)");
        }
    }

    public static string PathFor(string dataDir) => System.IO.Path.Combine(dataDir, "search.sqlite");

    public void Dispose() => _c.Dispose();

    public long Count => _c.Long("SELECT count(*) FROM docs");

    /// <summary>Brings the index in line with the archive: new or changed versions replaced, posts gone removed. Returns rows changed.</summary>
    public int Update(SqliteConnection archive, Action<int, int>? progress = null)
    {
        var have = new Dictionary<long, long>();
        using (var cmd = _c.Cmd("SELECT msg_id, version FROM docs"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) have[r.GetInt64(0)] = r.GetInt64(1);
        var want = new Dictionary<long, long>();
        using (var cmd = archive.Cmd("SELECT msg_id, version FROM posts"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) want[r.GetInt64(0)] = r.GetInt64(1);
        var changed = want.Where(kv => !have.TryGetValue(kv.Key, out var v) || v != kv.Value).Select(kv => kv.Key).Order().ToList();
        var gone = have.Keys.Where(k => !want.ContainsKey(k)).ToList();
        if (changed.Count == 0 && gone.Count == 0) return 0;

        if (gone.Count > 0)
            _c.Tx(() => { foreach (var m in gone) Delete(m); });
        var done = 0;
        foreach (var chunk in changed.Chunk(500))
        {
            _c.Tx(() =>
            {
                using var cmd = archive.Cmd($"""
                    SELECT p.msg_id, p.version, p.topic_id, p.board_id, p.author_id, p.author_name, p.posted_utc, v.subject, v.body_text_noquotes
                    FROM posts p JOIN post_versions v ON v.msg_id = p.msg_id AND v.version = p.version
                    WHERE p.msg_id IN ({string.Join(",", chunk)})
                    """);
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    var m = r.GetInt64(0);
                    if (have.ContainsKey(m)) Delete(m);
                    _c.Exec("""
                        INSERT INTO docs(msg_id, version, topic_id, board_id, author_id, author_name, posted_utc) VALUES ($m, $v, $t, $b, $a, $n, $p)
                        """, ("$m", m), ("$v", r.GetInt64(1)), ("$t", r.GetInt64(2)), ("$b", r.NullableLong(3)), ("$a", r.NullableLong(4)),
                        ("$n", r.GetString(5)), ("$p", r.GetString(6)));
                    _c.Exec("INSERT INTO words(rowid, subject, body) VALUES ($m, $s, $b)", ("$m", m), ("$s", r.GetString(7)), ("$b", r.GetString(8)));
                    _c.Exec("INSERT INTO grams(rowid, body) VALUES ($m, $b)", ("$m", m), ("$b", r.GetString(7) + "\n" + r.GetString(8)));
                }
            });
            done += chunk.Length;
            progress?.Invoke(done, changed.Count);
        }
        return changed.Count + gone.Count;
    }

    private void Delete(long msg)
    {
        _c.Exec("DELETE FROM docs WHERE msg_id = $m", ("$m", msg));
        _c.Exec("DELETE FROM words WHERE rowid = $m", ("$m", msg));
        _c.Exec("DELETE FROM grams WHERE rowid = $m", ("$m", msg));
    }

    /// <summary>
    /// Turns what was typed into an FTS5 query that can't be a syntax error: each word or "quoted phrase" becomes a quoted
    /// string (all must match), a trailing * keeps a prefix search, a leading - excludes. Null when nothing is left.
    /// </summary>
    public static string? WordsQuery(string text)
    {
        var plus = new List<string>();
        var minus = new List<string>();
        var i = 0;
        while (i < text.Length)
        {
            if (char.IsWhiteSpace(text[i])) { i++; continue; }
            var neg = text[i] == '-' && i + 1 < text.Length && !char.IsWhiteSpace(text[i + 1]);
            if (neg) i++;
            string term;
            if (text[i] == '"')
            {
                var end = text.IndexOf('"', i + 1);
                if (end < 0) end = text.Length;
                term = text[(i + 1)..end];
                i = end + 1;
            }
            else
            {
                var end = i;
                while (end < text.Length && !char.IsWhiteSpace(text[end])) end++;
                term = text[i..end];
                i = end;
            }
            var prefix = term.EndsWith('*');
            term = term.Trim('*').Trim();
            if (term.Length == 0) continue;
            var q = "\"" + term.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" + (prefix ? "*" : "");
            (neg ? minus : plus).Add(q);
        }
        if (plus.Count == 0) return null;
        return string.Join(" AND ", plus) + string.Concat(minus.Select(m => " NOT " + m));
    }

    /// <summary>A substring for the trigram index (at least 3 characters), quoted, or null.</summary>
    public static string? ContainsQuery(string text)
    {
        var t = text.Trim().Trim('"').Trim();
        return t.Length < 3 ? null : "\"" + t.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    private const char Open = '\u0001', Close = '\u0002';

    /// <summary>FTS5's snippet with the markers turned into &lt;mark&gt; after everything else is HTML-escaped.</summary>
    private static string SnippetHtml(string raw) =>
        System.Net.WebUtility.HtmlEncode(raw).Replace(Open.ToString(), "<mark>", StringComparison.Ordinal).Replace(Close.ToString(), "</mark>", StringComparison.Ordinal);

    public SearchResult Search(SearchQuery q, IReadOnlyCollection<long>? boards)
    {
        var words = q.Mode != "contains";
        var match = words ? WordsQuery(q.Text) : ContainsQuery(q.Text);
        var filtered = q.Topic is not null || !string.IsNullOrWhiteSpace(q.Author);
        if (match is null && (q.Text.Trim().Length > 0 || !filtered))
            return new SearchResult(0, [], words ? "Type a word to search for." : "Type at least 3 characters to search for.");
        var table = words ? "words" : "grams";
        var where = new List<string>();
        var args = new List<(string, object?)>();
        if (match is not null) { where.Add($"{table} MATCH $q"); args.Add(("$q", match)); }
        if (q.Topic is { } topic) { where.Add("d.topic_id = $topic"); args.Add(("$topic", topic)); }
        if (boards is { Count: > 0 }) where.Add($"d.board_id IN ({string.Join(",", boards)})");
        if (!string.IsNullOrWhiteSpace(q.Author)) { where.Add("d.author_name = $a COLLATE NOCASE"); args.Add(("$a", q.Author.Trim())); }
        if (Day(q.From) is { } from) { where.Add("d.posted_utc >= $from"); args.Add(("$from", from + "T00:00:00Z")); }
        if (Day(q.To) is { } to) { where.Add("d.posted_utc <= $to"); args.Add(("$to", to + "T23:59:59Z")); }
        var cond = string.Join(" AND ", where);
        var order = q.Order switch
        {
            "newest" => "d.posted_utc DESC, d.msg_id DESC",
            "oldest" => "d.posted_utc, d.msg_id",
            _ => words && match is not null ? $"bm25({table}), d.posted_utc DESC" : "d.posted_utc DESC, d.msg_id DESC",
        };
        var col = words ? 1 : 0;
        // filters only (an author's or a topic's posts): no text match, no snippet
        var source = match is null ? "docs d JOIN words ON words.rowid = d.msg_id" : $"{table} JOIN docs d ON d.msg_id = {table}.rowid";
        var snippet = match is null ? "substr(words.body, 1, 200)" : $"snippet({table}, {col}, '{Open}', '{Close}', '…', 28)";
        try
        {
            var total = _c.Long($"SELECT count(*) FROM {source} WHERE {cond}", [.. args]);
            var hits = new List<SearchHit>();
            using (var cmd = _c.Cmd($"""
                SELECT d.msg_id, d.topic_id, d.board_id, d.author_id, d.author_name, d.posted_utc,
                    {snippet}, {(words || match is null ? "words.subject" : "''")}
                FROM {source} WHERE {cond} ORDER BY {order} LIMIT $n OFFSET $o
                """, [.. args, ("$n", q.PerPage), ("$o", (long)(Math.Max(1, q.Page) - 1) * q.PerPage)]))
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                    hits.Add(new SearchHit(r.GetInt64(0), r.GetInt64(1), r.NullableLong(2), r.NullableLong(3), r.GetString(4), r.GetString(5),
                        r.GetString(7), SnippetHtml(r.GetString(6))));
            return new SearchResult(total, hits, null);
        }
        catch (SqliteException e)
        {
            return new SearchResult(0, [], "The search couldn't be run: " + e.Message);
        }
    }

    private static string? Day(string? s) =>
        DateOnly.TryParseExact(s?.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            ? d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : null;
}
