using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Paperwasp.Net;
using Paperwasp.Sys;
using ZstdSharp;

namespace Paperwasp.Storage;

/// <summary>One stored exchange, without its body.</summary>
public sealed record StoredResponse
{
    public required long Id { get; init; }
    public long? RunId { get; init; }
    public required string FetchedAt { get; init; }
    public string? ServerDate { get; init; }
    public required string Method { get; init; }
    public required string Url { get; init; }
    public required string Kind { get; init; }
    public long? ReqId { get; init; }
    public long? ReqStart { get; init; }
    public long? ReqMsg { get; init; }
    public string? ReqUrl { get; init; }
    public required int Status { get; init; }
    public required string RClass { get; init; }
    public string? Reason { get; init; }
    public double? Duration { get; init; }
    public required string HeadersJson { get; init; }
    public string? BodySha256 { get; init; }
    public required long BodyLen { get; init; }
    public required bool Redacted { get; init; }
    public string? SmfVersion { get; init; }
    public long? MemberId { get; init; }
    public required string ToolVersion { get; init; }

    private IReadOnlyDictionary<string, string>? _headers;

    public IReadOnlyDictionary<string, string> Headers =>
        _headers ??= JsonSerializer.Deserialize<Dictionary<string, string>>(HeadersJson) ?? [];

    public string? Header(string name) => Headers.TryGetValue(name, out var v) ? v : null;
}

public sealed record RawTotals(long Responses, long Blobs, long RawBytes, long StoredBytes, IReadOnlyDictionary<string, long> ByClass);

/// <summary>
/// The raw store (brief §8.8, schema §9.1): every exchange of every class, labelled, bodies page-redacted,
/// zstd level 12, stored once per SHA-256. The source of truth: every table can be rebuilt from it.
/// </summary>
public sealed class RawStore : IDisposable
{
    public const int Level = 12;
    public static string ToolVersion => "paperwasp-" + (typeof(RawStore).Assembly.GetName().Version is { } v ? $"{v.Major}.{v.Minor}.{v.Build}" : "0");

    private static readonly Regex SmfVersionRx = new(@"SMF (2\.\d+(?:\.\d+)?(?: [A-Za-z]+ ?\d*)?)\s*&copy;", RegexOptions.Compiled);

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS dictionaries (
            id INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL,
            sample_count INTEGER NOT NULL,
            sha256 TEXT NOT NULL UNIQUE,
            data BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS blobs (
            sha256 TEXT PRIMARY KEY,
            raw_len INTEGER NOT NULL,
            codec TEXT NOT NULL,
            dict_id INTEGER REFERENCES dictionaries(id),
            data BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS responses (
            id INTEGER PRIMARY KEY,
            run_id INTEGER,
            fetched_at TEXT NOT NULL,
            server_date TEXT,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            kind TEXT NOT NULL,
            req_id INTEGER,
            req_start INTEGER,
            req_msg INTEGER,
            req_url TEXT,
            status INTEGER NOT NULL,
            rclass TEXT NOT NULL,
            reason TEXT,
            duration REAL,
            headers TEXT NOT NULL,
            body_sha256 TEXT REFERENCES blobs(sha256),
            body_len INTEGER NOT NULL,
            redacted INTEGER NOT NULL,
            smf_version TEXT,
            member_id INTEGER,
            tool_version TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS responses_req ON responses(kind, req_id, req_start);
        CREATE INDEX IF NOT EXISTS responses_run ON responses(run_id);
        """;

    private readonly SqliteConnection _c;
    private readonly PageRedactor _redactor;
    private readonly Dictionary<long, (Compressor? C, Decompressor D)> _dicts = [];
    private Compressor? _plainComp;
    private Decompressor? _plainDec;
    private long? _currentDict;

    public string Path { get; }

    public RawStore(string path, SecretRegistry secrets, Func<DateTimeOffset>? now = null)
    {
        Path = path;
        _redactor = new PageRedactor(secrets);
        _c = Db.Open(path);
        Db.Migrate(_c, path, [Schema], now ?? (() => DateTimeOffset.UtcNow));
        _c.Exec("INSERT OR IGNORE INTO meta(key, value) VALUES ('created_by', $t)", ("$t", ToolVersion));
        _currentDict = _c.Scalar("SELECT max(id) FROM dictionaries") is long d ? d : null;
    }

    private RawStore(string path, SqliteConnection readOnly)
    {
        Path = path;
        _redactor = new PageRedactor(new SecretRegistry());
        _c = readOnly;
        _currentDict = null;
        ReadOnly = true;
    }

    /// <summary>Opens an existing raw store for reading only (e.g. another tool's store, for parse-check).</summary>
    public static RawStore OpenReadOnly(string path) => new(path, Db.OpenReadOnly(path));

    public bool ReadOnly { get; }

    public void Dispose()
    {
        foreach (var (c, d) in _dicts.Values) { c?.Dispose(); d.Dispose(); }
        _dicts.Clear();
        _plainComp?.Dispose();
        _plainDec?.Dispose();
        _c.Dispose();
    }

    private object? _writer;

    /// <summary>
    /// Only one recorder may write through this store (lesson 12: two recorders on one fetcher once stored every
    /// exchange twice). A second one is refused.
    /// </summary>
    public void AttachWriter(object writer)
    {
        if (_writer is not null && !ReferenceEquals(_writer, writer))
            throw new InvalidOperationException("a second recorder was attached to the raw store");
        _writer = writer;
    }

    // ---- writing ---------------------------------------------------------------------------------------

    /// <summary>Keeps one exchange; committed before returning. Returns the response id.</summary>
    public long Put(FetchResult r, long? runId)
    {
        var text = r.IsText;
        var (body, changed) = text && r.Body.Length > 0 ? _redactor.Redact(r.Body) : (r.Body, false);
        var url = RedactString(r.Url);
        var reason = RedactString(r.Reason);
        var headers = HeadersJson(r);
        string? smfVersion = null;
        if (text)
        {
            var view = Encoding.UTF8.GetString(body);
            if (SmfVersionRx.Match(view) is { Success: true } m) smfVersion = m.Groups[1].Value;
        }

        return _c.Tx(() => Insert(r, runId, body, changed, url, reason, headers, smfVersion));
    }

    private long Insert(FetchResult r, long? runId, byte[] body, bool changed, string url, string reason, string headers, string? smfVersion)
    {
        string? sha = null;
        if (body.Length > 0)
        {
            sha = Convert.ToHexStringLower(SHA256.HashData(body));
            if (_c.Scalar("SELECT 1 FROM blobs WHERE sha256 = $s", ("$s", sha)) is null)
            {
                var (data, dictId) = Compress(body);
                _c.Exec("INSERT INTO blobs(sha256, raw_len, codec, dict_id, data) VALUES ($s, $n, 'zstd', $d, $b)",
                    ("$s", sha), ("$n", body.Length), ("$d", dictId), ("$b", data));
            }
        }
        _c.Exec("""
            INSERT INTO responses(run_id, fetched_at, server_date, method, url, kind, req_id, req_start, req_msg, req_url,
                status, rclass, reason, duration, headers, body_sha256, body_len, redacted, smf_version, member_id, tool_version)
            VALUES ($run, $at, $sd, $m, $url, $k, $rid, $rst, $rmsg, $rurl, $st, $cl, $why, $dur, $h, $sha, $len, $red, $ver, $mem, $tool)
            """,
            ("$run", runId), ("$at", Iso.Utc(r.FetchedAt)), ("$sd", r.ServerDate is { } sd ? Iso.Utc(sd) : null), ("$m", r.Method),
            ("$url", url), ("$k", r.Request.Kind.Name()), ("$rid", r.Request.Id), ("$rst", r.Request.Start), ("$rmsg", r.Request.Msg),
            ("$rurl", r.Request.Url is { } ru ? RedactString(ru) : null), ("$st", r.Status), ("$cl", r.Class.Name()), ("$why", reason),
            ("$dur", r.Duration), ("$h", headers), ("$sha", sha), ("$len", body.Length), ("$red", changed ? 1 : 0),
            ("$ver", smfVersion), ("$mem", r.MemberId), ("$tool", ToolVersion));
        return _c.Long("SELECT last_insert_rowid()");
    }

    private string RedactString(string s) =>
        Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(s)) is var view && _redactor.RedactText(view) is var red && red != view
            ? Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(red))
            : s;

    /// <summary>Lower-case names, sorted; cookie values masked (attributes kept); Location page-redacted.</summary>
    internal string HeadersJson(FetchResult r)
    {
        var h = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in r.Headers) h[k.ToLowerInvariant()] = v;
        if (h.ContainsKey("set-cookie"))
        {
            var cookies = r.SetCookies.Count > 0 ? r.SetCookies : [h["set-cookie"]];
            h["set-cookie"] = string.Join(", ", cookies.Select(MaskSetCookie));
        }
        if (h.TryGetValue("cookie", out var ck))
            h["cookie"] = string.Join("; ", ck.Split(';').Select(p => p.Trim()).Where(p => p.Length > 0)
                .Select(p => p.Contains('=') ? p[..p.IndexOf('=')] + "=" + LogRedactor.Mask : p));
        if (h.TryGetValue("location", out var loc)) h["location"] = RedactString(loc);
        return JsonSerializer.Serialize(h);
    }

    internal static string MaskSetCookie(string header)
    {
        var parts = header.Split(';');
        var nv = parts[0];
        var eq = nv.IndexOf('=');
        var masked = (eq < 0 ? nv.Trim() : nv[..eq].Trim()) + "=" + LogRedactor.Mask;
        return string.Join(";", new[] { masked }.Concat(parts.Skip(1)));
    }

    private (byte[] Data, long? DictId) Compress(byte[] body)
    {
        if (_currentDict is { } d)
        {
            var c = DictFor(d).C ?? throw new InvalidOperationException("dictionary without compressor");
            return (c.Wrap(body).ToArray(), d);
        }
        _plainComp ??= new Compressor(Level);
        return (_plainComp.Wrap(body).ToArray(), null);
    }

    private (Compressor? C, Decompressor D) DictFor(long id)
    {
        if (_dicts.TryGetValue(id, out var pair)) return pair;
        var data = (byte[])(_c.Scalar("SELECT data FROM dictionaries WHERE id = $i", ("$i", id))
                            ?? throw new InvalidDataException($"dictionary {id} is missing"));
        var comp = new Compressor(Level);
        comp.LoadDictionary(data);
        var dec = new Decompressor();
        dec.LoadDictionary(data);
        return _dicts[id] = (comp, dec);
    }

    /// <summary>
    /// Trains a zstd dictionary from up to sampleCount stored text bodies (newest first). Dictionaries are kept
    /// forever: older blobs keep naming theirs. Returns the new dictionary id, or null with too few samples.
    /// </summary>
    public long? TrainDictionary(int sampleCount = 2000, int capacity = 112 * 1024)
    {
        var samples = new List<byte[]>();
        using (var cmd = _c.Cmd("""
            SELECT DISTINCT body_sha256 FROM responses
            WHERE body_sha256 IS NOT NULL AND kind IN ('board_index','board','topic','topic_msg','profile','member_list')
            ORDER BY id DESC LIMIT $n
            """, ("$n", sampleCount)))
        using (var rd = cmd.ExecuteReader())
            while (rd.Read()) samples.Add(Body(rd.GetString(0)));
        if (samples.Count < 50) return null;
        var dict = DictBuilder.TrainFromBuffer(samples, capacity).ToArray();
        var sha = Convert.ToHexStringLower(SHA256.HashData(dict));
        _c.Exec("INSERT OR IGNORE INTO dictionaries(created_at, sample_count, sha256, data) VALUES ($t, $n, $s, $d)",
            ("$t", Iso.Utc(DateTimeOffset.UtcNow)), ("$n", samples.Count), ("$s", sha), ("$d", dict));
        _currentDict = _c.Long("SELECT id FROM dictionaries WHERE sha256 = $s", ("$s", sha));
        return _currentDict;
    }

    // ---- reading ---------------------------------------------------------------------------------------

    private const string Columns = """
        id, run_id, fetched_at, server_date, method, url, kind, req_id, req_start, req_msg, req_url, status, rclass, reason,
        duration, headers, body_sha256, body_len, redacted, smf_version, member_id, tool_version
        """;

    private static StoredResponse Read(SqliteDataReader r) => new()
    {
        Id = r.GetInt64(0), RunId = r.NullableLong(1), FetchedAt = r.GetString(2), ServerDate = r.NullableString(3),
        Method = r.GetString(4), Url = r.GetString(5), Kind = r.GetString(6), ReqId = r.NullableLong(7),
        ReqStart = r.NullableLong(8), ReqMsg = r.NullableLong(9), ReqUrl = r.NullableString(10), Status = r.GetInt32(11),
        RClass = r.GetString(12), Reason = r.NullableString(13), Duration = r.NullableDouble(14), HeadersJson = r.GetString(15),
        BodySha256 = r.NullableString(16), BodyLen = r.GetInt64(17), Redacted = r.GetInt64(18) != 0,
        SmfVersion = r.NullableString(19), MemberId = r.NullableLong(20), ToolVersion = r.GetString(21),
    };

    public StoredResponse? Get(long id)
    {
        using var cmd = _c.Cmd($"SELECT {Columns} FROM responses WHERE id = $i", ("$i", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? Read(r) : null;
    }

    /// <summary>Responses with id above afterId, in id order; optionally only some kinds or classes.</summary>
    public IEnumerable<StoredResponse> Iterate(long afterId = 0, IReadOnlyCollection<string>? kinds = null, IReadOnlyCollection<string>? classes = null)
    {
        var where = new List<string> { "id > $after" };
        var args = new List<(string, object?)> { ("$after", afterId) };
        void In(string col, IReadOnlyCollection<string>? vals, string prefix)
        {
            if (vals is null) return;
            var names = vals.Select((v, i) => { args.Add(($"${prefix}{i}", v)); return $"${prefix}{i}"; }).ToList();
            where.Add($"{col} IN ({(names.Count == 0 ? "NULL" : string.Join(",", names))})");
        }
        In("kind", kinds, "k");
        In("rclass", classes, "c");
        using var cmd = _c.Cmd($"SELECT {Columns} FROM responses WHERE {string.Join(" AND ", where)} ORDER BY id", [.. args]);
        using var r = cmd.ExecuteReader();
        while (r.Read()) yield return Read(r);
    }

    public List<StoredResponse> ForRun(long runId)
    {
        var list = new List<StoredResponse>();
        using var cmd = _c.Cmd($"SELECT {Columns} FROM responses WHERE run_id = $r ORDER BY id", ("$r", runId));
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(Read(r));
        return list;
    }

    public long LastId => _c.Long("SELECT coalesce(max(id), 0) FROM responses");

    /// <summary>The stored (redacted) bytes of a blob.</summary>
    public byte[] Body(string sha256)
    {
        using var cmd = _c.Cmd("SELECT codec, dict_id, data FROM blobs WHERE sha256 = $s", ("$s", sha256));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) throw new InvalidDataException($"blob {sha256} is missing");
        return Decompress(sha256, r.GetString(0), r.NullableLong(1), (byte[])r.GetValue(2));
    }

    private byte[] Decompress(string sha256, string codec, long? dictId, byte[] data)
    {
        if (codec != "zstd") throw new InvalidDataException($"blob {sha256}: unknown codec {codec}");
        if (dictId is { } d) return DictFor(d).D.Unwrap(data).ToArray();
        _plainDec ??= new Decompressor();
        return _plainDec.Unwrap(data).ToArray();
    }

    public byte[] Body(StoredResponse s) => s.BodySha256 is { } sha ? Body(sha) : [];

    /// <summary>The body as UTF-8 with U+FFFD for invalid bytes (for parsing only).</summary>
    public string Text(StoredResponse s) => Encoding.UTF8.GetString(Body(s));

    /// <summary>Recomputes every blob's SHA-256 and checks every response's blob exists. Returns the problems.</summary>
    public List<string> Verify(int limit = 100)
    {
        var problems = new List<string>();
        using (var cmd = _c.Cmd("SELECT sha256, raw_len, codec, dict_id, data FROM blobs"))
        using (var r = cmd.ExecuteReader())
        {
            while (r.Read())
            {
                var sha = r.GetString(0);
                try
                {
                    var b = Decompress(sha, r.GetString(2), r.NullableLong(3), (byte[])r.GetValue(4));
                    if (b.Length != r.GetInt64(1)) problems.Add($"blob {sha}: length {b.Length}, expected {r.GetInt64(1)}");
                    else if (Convert.ToHexStringLower(SHA256.HashData(b)) != sha) problems.Add($"blob {sha}: SHA-256 mismatch");
                }
                catch (Exception e) when (e is InvalidDataException or ZstdException)
                {
                    problems.Add($"blob {sha}: {e.Message}");
                }
                if (problems.Count >= limit) return problems;
            }
        }
        using (var cmd = _c.Cmd("SELECT r.id, r.body_sha256 FROM responses r LEFT JOIN blobs b ON b.sha256 = r.body_sha256 WHERE r.body_sha256 IS NOT NULL AND b.sha256 IS NULL"))
        using (var r = cmd.ExecuteReader())
            while (r.Read() && problems.Count < limit) problems.Add($"response {r.GetInt64(0)}: blob {r.GetString(1)} missing");
        return problems;
    }

    public RawTotals Totals()
    {
        var byClass = new SortedDictionary<string, long>(StringComparer.Ordinal);
        using (var cmd = _c.Cmd("SELECT rclass, count(*) FROM responses GROUP BY rclass"))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) byClass[r.GetString(0)] = r.GetInt64(1);
        return new RawTotals(
            _c.Long("SELECT count(*) FROM responses"),
            _c.Long("SELECT count(*) FROM blobs"),
            _c.Long("SELECT coalesce(sum(raw_len), 0) FROM blobs"),
            _c.Long("SELECT coalesce(sum(length(data)), 0) FROM blobs"),
            byClass);
    }

    /// <summary>Online copy for backups.</summary>
    public void VacuumInto(string path) => _c.Exec("VACUUM INTO $p", ("$p", path));

    internal SqliteConnection Connection => _c;

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"raw store {Path}");
}

/// <summary>
/// When a run stops on a response, a redacted copy goes to data\diagnostics (lesson 1: keep the page that
/// stopped the run). Never read as content.
/// </summary>
public static class Diagnostics
{
    public static string Write(string dataDir, FetchResult r, SecretRegistry secrets, string why)
    {
        var dir = System.IO.Path.Combine(dataDir, "diagnostics");
        Directory.CreateDirectory(dir);
        var stamp = r.FetchedAt.UtcDateTime.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        var path = System.IO.Path.Combine(dir, $"{stamp}-{r.Request.Kind.Name()}.html");
        for (var i = 2; File.Exists(path); i++) path = System.IO.Path.Combine(dir, $"{stamp}-{r.Request.Kind.Name()}-{i}.html");
        var red = new PageRedactor(secrets);
        var log = new LogRedactor(secrets);
        var head = new StringBuilder();
        head.Append("<!-- paperwasp diagnostic copy (redacted; never content)\n");
        head.Append(CultureInfo.InvariantCulture, $"stopped: {Clean(log.Redact(why))}\n");
        head.Append(CultureInfo.InvariantCulture, $"{r.Method} {Clean(log.Redact(r.Url))} -> {r.Status} ({r.Class.Name()}: {Clean(log.Redact(r.Reason))})\n");
        head.Append(CultureInfo.InvariantCulture, $"fetched {Iso.Utc(r.FetchedAt)}\n");
        foreach (var (k, v) in r.Headers.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            var value = k is "set-cookie" or "cookie" ? LogRedactor.Mask : log.Redact(v);
            head.Append(CultureInfo.InvariantCulture, $"{k}: {Clean(value)}\n");
        }
        head.Append("-->\n");
        var body = r.IsText ? red.Redact(r.Body).Bytes : Encoding.UTF8.GetBytes($"<!-- {r.Body.Length} bytes of non-text body not copied -->");
        using var f = File.Create(path);
        f.Write(Encoding.UTF8.GetBytes(head.ToString()));
        f.Write(body);
        return path;
    }

    private static string Clean(string s) => s.Replace("--", "- -", StringComparison.Ordinal);
}
