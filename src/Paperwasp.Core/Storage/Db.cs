using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Paperwasp.Storage;

/// <summary>
/// SQLite helpers. Microsoft.Data.Sqlite has no implicit transactions: callers open them explicitly
/// (and use SAVEPOINTs for per-page rollback).
/// </summary>
public static class Db
{
    public static SqliteConnection Open(string path, bool wal = true)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (dir is not null) Directory.CreateDirectory(dir);
        var cs = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            DefaultTimeout = 30,
        }.ToString();
        var c = new SqliteConnection(cs);
        c.Open();
        if (wal) c.Exec("PRAGMA journal_mode=WAL");
        c.Exec("PRAGMA synchronous=NORMAL");
        c.Exec("PRAGMA foreign_keys=ON");
        c.Exec("PRAGMA busy_timeout=30000");
        return c;
    }

    /// <summary>Opens an existing database read-only: nothing (not even WAL mode or a migration) is written.</summary>
    public static SqliteConnection OpenReadOnly(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException("no such database", path);
        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
            DefaultTimeout = 30,
        }.ToString());
        c.Open();
        return c;
    }

    public static int Exec(this SqliteConnection c, string sql, params (string Name, object? Value)[] args)
    {
        using var cmd = c.Cmd(sql, args);
        return cmd.ExecuteNonQuery();
    }

    public static SqliteCommand Cmd(this SqliteConnection c, string sql, params (string Name, object? Value)[] args)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        return cmd;
    }

    public static object? Scalar(this SqliteConnection c, string sql, params (string Name, object? Value)[] args)
    {
        using var cmd = c.Cmd(sql, args);
        var v = cmd.ExecuteScalar();
        return v is DBNull ? null : v;
    }

    public static long Long(this SqliteConnection c, string sql, params (string Name, object? Value)[] args) =>
        Convert.ToInt64(c.Scalar(sql, args) ?? 0L, CultureInfo.InvariantCulture);

    public static long? NullableLong(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt64(i);
    public static string? NullableString(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
    public static double? NullableDouble(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetDouble(i);

    public static int UserVersion(this SqliteConnection c) => (int)c.Long("PRAGMA user_version");

    /// <summary>
    /// Runs f inside BEGIN IMMEDIATE … COMMIT (rolled back if it throws). Plain SQL rather than
    /// SqliteTransaction, so helper methods need no transaction object passed around.
    /// </summary>
    public static T Tx<T>(this SqliteConnection c, Func<T> f)
    {
        if (!c.IsAutocommit()) return f(); // already inside one: join it
        c.Exec("BEGIN IMMEDIATE");
        try
        {
            var v = f();
            c.Exec("COMMIT");
            return v;
        }
        catch
        {
            if (!c.IsAutocommit()) c.Exec("ROLLBACK");
            throw;
        }
    }

    public static void Tx(this SqliteConnection c, Action f) => c.Tx(() => { f(); return 0; });

    /// <summary>Runs f inside a SAVEPOINT; on an exception rolls back to it and rethrows.</summary>
    public static T Savepoint<T>(this SqliteConnection c, string name, Func<T> f)
    {
        c.Exec($"SAVEPOINT {name}");
        try
        {
            var v = f();
            c.Exec($"RELEASE {name}");
            return v;
        }
        catch
        {
            c.Exec($"ROLLBACK TO {name}");
            c.Exec($"RELEASE {name}");
            throw;
        }
    }

    /// <summary>True when no transaction is open on the connection.</summary>
    public static bool IsAutocommit(this SqliteConnection c) => sqlite3_get_autocommit(c.Handle!) != 0;

    private static int sqlite3_get_autocommit(SQLitePCL.sqlite3 db) => SQLitePCL.raw.sqlite3_get_autocommit(db);

    /// <summary>
    /// Brings a database to the newest schema. Each migration runs in its own transaction and bumps
    /// PRAGMA user_version. An existing database (version above 0) is copied with VACUUM INTO first.
    /// </summary>
    public static void Migrate(SqliteConnection c, string path, IReadOnlyList<string> migrations, Func<DateTimeOffset> now)
    {
        var v = c.UserVersion();
        if (v > migrations.Count)
            throw new InvalidOperationException($"{path} has schema version {v}, newer than this tool knows ({migrations.Count}); use a newer Paperwasp");
        if (v == migrations.Count) return;
        if (v > 0)
        {
            var backup = $"{path}.before-v{v + 1}-{now().UtcDateTime:yyyyMMdd-HHmmss}.bak";
            c.Exec("VACUUM INTO $p", ("$p", backup));
        }
        for (var i = v; i < migrations.Count; i++)
        {
            var sql = migrations[i] + $";\nPRAGMA user_version = {i + 1};";
            c.Tx(() => c.Exec(sql));
        }
    }
}
