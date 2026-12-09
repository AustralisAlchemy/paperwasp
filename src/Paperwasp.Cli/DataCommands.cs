using System.Globalization;
using Paperwasp.Checks;
using Paperwasp.Cli.Menu;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Extract;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

/// <summary>Offline commands over the stored data: reparse, verify, dump. None of them makes a request.</summary>
public static class DataCommands
{
    /// <summary>reparse [--twice] [--no-backup]: rebuild every content table from the raw store.</summary>
    public static int Reparse(Args a, AppConfig cfg, TextWriter o, TextWriter err)
    {
        if (!File.Exists(RunContext.RawPath(cfg))) { o.WriteLine("No raw store yet."); return 1; }
        RunLock lk;
        try { lk = RunLock.Acquire(cfg.Paths.DataDir, [], ["reparse"]); }
        catch (RunLockHeld e) { err.WriteLine(e.Message); return 1; }
        using (lk)
        {
            using var archive = new Archive(RunContext.ArchivePath(cfg));
            using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
            if (!a.Flags.Contains("--no-backup") && archive.Connection.Long("SELECT count(*) FROM posts") > 0)
            {
                var dir = Path.Combine(cfg.Paths.BackupDir, "pre-reparse");
                Directory.CreateDirectory(dir);
                var path = Path.Combine(dir, $"archive-{DateTime.UtcNow:yyyyMMdd-HHmmss}.sqlite");
                archive.VacuumInto(path);
                foreach (var old in Directory.GetFiles(dir, "archive-*.sqlite").OrderByDescending(f => f, StringComparer.Ordinal).Skip(3)) File.Delete(old);
                o.WriteLine($"Backed up the archive to {path} (the newest 3 are kept).");
            }
            var ex = new Extractor(cfg, archive, raw);
            var totalRaw = raw.Totals().Responses;
            o.WriteLine($"Rebuilding the tables from {RunContext.RawPath(cfg)} with {Extractor.Version} (no requests)...");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var st = ex.Reparse(n => ColorConsole.Progress(o, "reparse", n, totalRaw, sw.Elapsed));
            ColorConsole.EndProgress();
            Report(st, sw.Elapsed, o);
            if (!a.Flags.Contains("--twice")) return st.Failed == 0 ? 0 : 1;

            var first = Extractor.Digest(archive.Connection);
            o.WriteLine("Rebuilding again to check the tables come out identical...");
            var st2 = ex.Reparse();
            var second = Extractor.Digest(archive.Connection);
            var diff = first.Where(kv => second.GetValueOrDefault(kv.Key) != kv.Value).Select(kv => kv.Key).ToList();
            foreach (var (t, d) in second) o.WriteLine($"  {t,-20} {d.Split(':')[0],9} rows  {d.Split(':')[1][..16]}");
            if (diff.Count == 0 && st2.Applied == st.Applied)
            {
                o.WriteLine($"  ok   both rebuilds give identical tables ({second.Count} tables).");
                return st.Failed == 0 ? 0 : 1;
            }
            o.WriteLine($"  FAIL the rebuilds differ in: {string.Join(", ", diff)}");
            return 3;
        }
    }

    private static void Report(ExtractStats st, TimeSpan took, TextWriter o)
    {
        o.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"  {st.Applied:N0} pages applied ({string.Join(", ", st.ByKind.Select(kv => $"{kv.Key} {kv.Value:N0}"))}), {st.Skipped:N0} without content, " +
            $"{st.Failed:N0} failed; up to raw {st.LastRawId:N0}; {LiveModel.Dur(took)}."));
        foreach (var f in st.Failures) o.WriteLine("  WARN " + f);
    }

    /// <summary>verify [--limit N] [--no-hashes]: read-only integrity checks.</summary>
    /// <summary>paperwasp stats [--top N] [--section WORD]: everything measurable, read-only and offline.</summary>
    public static int Stats(Args a, AppConfig cfg, TextWriter o)
    {
        var top = int.TryParse(a.Option("--top"), CultureInfo.InvariantCulture, out var t) && t > 0 ? t : 10;
        var only = a.Option("--section");
        var sections = Checks.Stats.Build(new Checks.Stats.Inputs(RunContext.ArchivePath(cfg), RunContext.RawPath(cfg), cfg.Paths.DataDir,
            cfg.Paths.BackupDir, cfg.Forum.PostsPerPage, (cfg.Pacing.MinDelay + cfg.Pacing.MaxDelay) / 2 + 0.4, DateTimeOffset.UtcNow, top));
        var shown = 0;
        foreach (var s in sections)
        {
            if (only is not null && !s.Title.Contains(only, StringComparison.OrdinalIgnoreCase)) continue;
            shown++;
            if (o is StatusWriter) ColorConsole.Header(s.Title);
            else o.WriteLine($"== {s.Title} ==");
            foreach (var l in s.Lines) o.WriteLine(l);
            o.WriteLine();
        }
        if (shown == 0) o.WriteLine($"No section matches '{only}'. Sections: {string.Join(", ", sections.Select(s => s.Title))}");
        return shown == 0 ? 1 : 0;
    }

    public static int Verify(Args a, AppConfig cfg, TextWriter o)
    {
        if (!File.Exists(RunContext.ArchivePath(cfg)) || !File.Exists(RunContext.RawPath(cfg))) { o.WriteLine("No data yet."); return 1; }
        using var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
        if (c.UserVersion() < Archive.ContentVersion) { o.WriteLine("The archive has no content tables yet: run paperwasp reparse first."); return 1; }
        using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
        var limit = int.TryParse(a.Option("--limit"), CultureInfo.InvariantCulture, out var l) ? l : 20;
        var rep = Integrity.Run(c, raw, cfg.Forum.MemberId, limit, hashes: !a.Flags.Contains("--no-hashes"));
        foreach (var line in rep.Lines) o.WriteLine(line);
        return rep.Problems == 0 ? 0 : 1;
    }

    /// <summary>dump [--out DIR]: CSV files for Excel (default: data\exports\csv-TIME).</summary>
    public static int Dump(Args a, AppConfig cfg, TextWriter o)
    {
        if (!File.Exists(RunContext.ArchivePath(cfg))) { o.WriteLine("No data yet."); return 1; }
        using var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
        if (c.UserVersion() < Archive.ContentVersion) { o.WriteLine("The archive has no content tables yet: run paperwasp reparse first."); return 1; }
        var dir = a.Option("--out") ?? Path.Combine(cfg.Paths.DataDir, "exports", $"csv-{DateTime.UtcNow:yyyyMMdd-HHmmss}");
        foreach (var (file, rows) in CsvDump.Write(c, dir))
            o.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  {file,-16} {rows,9:N0} rows"));
        o.WriteLine($"CSV files (UTF-8 with BOM, for Excel) in {dir}");
        return 0;
    }
}
