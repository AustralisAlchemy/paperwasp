using Microsoft.Data.Sqlite;
using Paperwasp.Net;
using Paperwasp.Storage;

namespace Paperwasp.Mirror;

public sealed record MirrorAsset(string Url, string Kind, string LocalPath, string Status, long? Bytes, string? Why);

/// <summary>
/// mirror.sqlite in the mirror folder (Py-D48): every file the mirror wants (URL, kind, local path, why), its status
/// (pending, ok, copied, missing, failed, refused) and size and SHA-256, and every request made with its outcome.
/// </summary>
public sealed class MirrorStore : IDisposable
{
    private readonly SqliteConnection _c;
    public string Dir { get; }

    public MirrorStore(string dir)
    {
        Dir = dir;
        Directory.CreateDirectory(dir);
        _c = Db.Open(Path.Combine(dir, "mirror.sqlite"));
        if (_c.UserVersion() == 0)
            _c.Tx(() => _c.Exec("""
                CREATE TABLE assets (url TEXT PRIMARY KEY, kind TEXT NOT NULL, local_path TEXT NOT NULL, status TEXT NOT NULL, bytes INTEGER,
                    sha256 TEXT, content_type TEXT, why TEXT, note TEXT, attempts INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);
                CREATE TABLE requests (id INTEGER PRIMARY KEY, at TEXT NOT NULL, url TEXT NOT NULL, http INTEGER NOT NULL, outcome TEXT NOT NULL,
                    bytes INTEGER NOT NULL, seconds REAL, note TEXT);
                CREATE TABLE pages (path TEXT PRIMARY KEY, kind TEXT NOT NULL, req_id INTEGER, req_start INTEGER, raw_id INTEGER NOT NULL,
                    fetched_at TEXT NOT NULL, written_at TEXT NOT NULL);
                PRAGMA user_version = 1;
                """));
    }

    public SqliteConnection Connection => _c;
    public void Dispose() => _c.Dispose();

    private static string Now => Iso.Utc(DateTimeOffset.UtcNow);

    /// <summary>Adds a wanted file (kept as it is when already known).</summary>
    public void Want(string url, string kind, string local, string why) =>
        _c.Exec("INSERT OR IGNORE INTO assets(url, kind, local_path, status, why, updated_at) VALUES ($u, $k, $l, 'pending', $w, $t)",
            ("$u", url), ("$k", kind), ("$l", local), ("$w", why), ("$t", Now));

    public void Set(string url, string status, long? bytes = null, string? sha = null, string? type = null, string? note = null) =>
        _c.Exec("""
            UPDATE assets SET status = $s, bytes = coalesce($b, bytes), sha256 = coalesce($h, sha256), content_type = coalesce($ct, content_type),
                note = $n, updated_at = $t WHERE url = $u
            """, ("$u", url), ("$s", status), ("$b", bytes), ("$h", sha), ("$ct", type), ("$n", note), ("$t", Now));

    public void Record(AssetOutcome o)
    {
        _c.Exec("INSERT INTO requests(at, url, http, outcome, bytes, seconds, note) VALUES ($t, $u, $h, $o, $b, $s, $n)",
            ("$t", Now), ("$u", o.Job.Url), ("$h", o.Http), ("$o", o.Status), ("$b", o.Bytes), ("$s", o.Seconds), ("$n", o.Note));
        _c.Exec("UPDATE assets SET attempts = attempts + $a WHERE url = $u", ("$a", o.Attempts), ("$u", o.Job.Url));
        Set(o.Job.Url, o.Status, o.Status == "ok" ? o.Bytes : null, o.Sha256, o.ContentType, o.Note);
    }

    public List<MirrorAsset> Assets(string? where = null, params (string, object?)[] args)
    {
        var list = new List<MirrorAsset>();
        using var cmd = _c.Cmd($"SELECT url, kind, local_path, status, bytes, why FROM assets {(where is null ? "" : "WHERE " + where)} ORDER BY kind, url", args);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new MirrorAsset(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.NullableLong(4), r.NullableString(5)));
        return list;
    }

    /// <summary>url → local path for every file that is in the mirror folder.</summary>
    public Dictionary<string, string> Local() =>
        Assets("status IN ('ok', 'copied')").ToDictionary(a => a.Url, a => a.LocalPath, StringComparer.Ordinal);

    public Dictionary<string, long> Counts()
    {
        var d = new Dictionary<string, long>(StringComparer.Ordinal);
        using var cmd = _c.Cmd("SELECT kind || ' ' || status, count(*) FROM assets GROUP BY 1 ORDER BY 1");
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = r.GetInt64(1);
        return d;
    }

    public Dictionary<string, long> PageRawIds()
    {
        var d = new Dictionary<string, long>(StringComparer.Ordinal);
        using var cmd = _c.Cmd("SELECT path, raw_id FROM pages");
        using var r = cmd.ExecuteReader();
        while (r.Read()) d[r.GetString(0)] = r.GetInt64(1);
        return d;
    }

    public void Page(string path, string kind, long? id, long? start, long rawId, string fetchedAt) =>
        _c.Exec("""
            INSERT INTO pages(path, kind, req_id, req_start, raw_id, fetched_at, written_at) VALUES ($p, $k, $i, $s, $r, $f, $t)
            ON CONFLICT(path) DO UPDATE SET raw_id = excluded.raw_id, fetched_at = excluded.fetched_at, written_at = excluded.written_at
            """, ("$p", path), ("$k", kind), ("$i", id), ("$s", start), ("$r", rawId), ("$f", fetchedAt), ("$t", Now));
}
