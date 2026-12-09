using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

/// <summary>
/// Moving the archive between computers (D25): set-data-dir points config.toml at another data folder, copy-data makes
/// a consistent copy of both databases (work queue included) to carry over. Neither makes a request.
/// </summary>
public static class DataFolder
{
    /// <summary>set-data-dir [DIR]: save a new [paths] data_dir in config.toml (asks for DIR when not given).</summary>
    /// <remarks>Works on a config that doesn't load yet (e.g. a Windows data_dir copied to Linux): the edited file must load.</remarks>
    public static int Set(Args a, string configPath, TextWriter o, TextWriter err, Host host)
    {
        if (!File.Exists(configPath)) { err.WriteLine($"config file not found: {configPath}"); return 2; }
        AppConfig? cfg = null;
        o.WriteLine($"Config file:         {Path.GetFullPath(configPath)}");
        try
        {
            cfg = AppConfig.Load(configPath);
            o.WriteLine($"Current data folder: {cfg.Paths.DataDir}");
            Describe(cfg.Paths.DataDir, o, "  ");
        }
        catch (ConfigError e) { o.WriteLine($"  WARN the config doesn't load as it is ({e.Message})"); }
        var dir = a.Words.ElementAtOrDefault(1) ?? Ask("New data folder (full path; Enter keeps the current one): ", o, host);
        if (string.IsNullOrWhiteSpace(dir)) { o.WriteLine("Unchanged."); return 0; }
        dir = dir.Trim().Trim('"');
        if (!Path.IsPathFullyQualified(dir)) { err.WriteLine($"'{dir}' is not a full path (e.g. D:\\paperwasp-data or /srv/paperwasp)."); return 2; }
        dir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir));
        if (cfg is not null && RunLock.IsHeld(Path.Combine(cfg.Paths.DataDir, "run.lock")))
        {
            err.WriteLine("A run is in progress in the current data folder; stop it first.");
            return 1;
        }
        AppConfig saved;
        try { saved = ConfigFile.SetDataDir(configPath, dir); }
        catch (Exception e) when (e is ConfigError or IOException or UnauthorizedAccessException)
        {
            err.WriteLine("Config not changed: " + e.Message);
            return 1;
        }
        o.WriteLine($"  ok   data folder set to {saved.Paths.DataDir}");
        Describe(saved.Paths.DataDir, o, "  ");
        if (Environment.GetEnvironmentVariable(Commands.DataDirEnvVar) is { Length: > 0 } env)
            o.WriteLine($"  WARN {Commands.DataDirEnvVar} is set ({env}) and overrides the config file until it is removed.");
        return 0;
    }

    /// <summary>copy-data [DEST]: VACUUM INTO copies of raw.sqlite and archive.sqlite, each checked, into DEST.</summary>
    public static int Copy(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        var raw = RunContext.RawPath(cfg);
        var archive = RunContext.ArchivePath(cfg);
        if (!File.Exists(raw) || !File.Exists(archive)) { err.WriteLine($"No archive in {cfg.Paths.DataDir} to copy."); return 1; }
        o.WriteLine($"Copying from: {cfg.Paths.DataDir}");
        Describe(cfg.Paths.DataDir, o, "  ");
        var dest = a.Words.ElementAtOrDefault(1) ?? Ask("Copy into folder (full path, e.g. a USB drive or network share): ", o, host);
        if (string.IsNullOrWhiteSpace(dest)) { o.WriteLine("Nothing copied."); return 0; }
        dest = dest.Trim().Trim('"');
        if (!Path.IsPathFullyQualified(dest)) { err.WriteLine($"'{dest}' is not a full path."); return 2; }
        dest = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dest));
        if (string.Equals(dest, Path.TrimEndingDirectorySeparator(Path.GetFullPath(cfg.Paths.DataDir)), StringComparison.OrdinalIgnoreCase))
        {
            err.WriteLine("That is the data folder itself.");
            return 2;
        }
        var outRaw = Path.Combine(dest, "raw.sqlite");
        var outArchive = Path.Combine(dest, "archive.sqlite");
        foreach (var f in new[] { outRaw, outArchive })
            if (File.Exists(f)) { err.WriteLine($"{f} already exists; choose an empty folder (nothing is overwritten)."); return 1; }

        RunLock lk;
        try { lk = RunLock.Acquire(cfg.Paths.DataDir, [], ["copy-data"]); }
        catch (RunLockHeld e) { err.WriteLine(e.Message + " Stop the run (S twice in the run panel) and copy afterwards."); return 1; }
        using (lk)
        {
            Directory.CreateDirectory(dest);
            foreach (var (src, dst) in new[] { (archive, outArchive), (raw, outRaw) })
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                o.WriteLine($"Copying {Path.GetFileName(src)} ({Mb(src)})...");
                try
                {
                    using (var c = Db.OpenReadOnly(src)) c.Exec("VACUUM INTO $p", ("$p", dst));
                    using (var c = Db.OpenReadOnly(dst))
                    {
                        var check = c.Scalar("PRAGMA quick_check") as string;
                        if (check != "ok") throw new IOException($"the copy of {Path.GetFileName(src)} fails quick_check: {check}");
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
                {
                    TryDelete(dst);
                    err.WriteLine($"Copy failed: {e.Message}");
                    return 1;
                }
                o.WriteLine($"  ok   {dst} ({Mb(dst)}, {sw.Elapsed.TotalSeconds:0} s, quick_check ok)");
            }
        }
        o.WriteLine();
        o.WriteLine("On the other computer:");
        o.WriteLine("  1. Put this folder somewhere local (not a network drive) and point Paperwasp at it:");
        o.WriteLine("     paperwasp set-data-dir <that folder>    (or Data > Change data folder in the menu)");
        o.WriteLine("  2. Check config.toml there: backup_dir and foreign_locks must be paths that exist on that computer");
        o.WriteLine("     (set foreign_locks = [] if no other archiver runs there).");
        o.WriteLine("  3. paperwasp credentials set   (passwords and saved sessions are per computer; the first run logs in: 5 requests)");
        o.WriteLine("  4. Run the same command again (e.g. crawl --topics): it continues where this one stopped.");
        o.WriteLine("  Never run Paperwasp against the forum from both computers: their run locks can't see each other.");
        return 0;
    }

    private static string? Ask(string prompt, TextWriter o, Host host)
    {
        o.Write(prompt);
        o.Flush();
        return host.ReadLine();
    }

    /// <summary>One line on what a data folder holds, so a wrong path (an empty folder: a crawl from scratch) shows.</summary>
    private static void Describe(string dir, TextWriter o, string indent)
    {
        var archive = Path.Combine(dir, "archive.sqlite");
        var raw = Path.Combine(dir, "raw.sqlite");
        if (!File.Exists(archive) || !File.Exists(raw))
        {
            o.WriteLine($"{indent}WARN no archive there yet: the next crawl would start from scratch.");
            return;
        }
        try
        {
            using var c = Db.OpenReadOnly(archive);
            using var r = Db.OpenReadOnly(raw);
            var responses = r.Long("SELECT count(*) FROM responses");
            var done = c.Long("SELECT count(*) FROM work_queue WHERE status IN ('done','not_found')");
            var pending = c.Long("SELECT count(*) FROM work_queue WHERE status IN ('pending','in_progress')");
            o.WriteLine($"{indent}holds {responses:N0} stored responses ({Mb(raw)}), {done:N0} pages done, {pending:N0} queued");
        }
        catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException)
        {
            o.WriteLine($"{indent}WARN could not read the archive there: {e.Message}");
        }
    }

    private static string Mb(string path) => $"{new FileInfo(path).Length / 1048576.0:N0} MB";

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
