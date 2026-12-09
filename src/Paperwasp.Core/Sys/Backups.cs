using System.Globalization;
using System.Text.Json;
using Paperwasp.Storage;

namespace Paperwasp.Sys;

public sealed record BackupInfo(string Path, DateTime CreatedUtc, long Bytes, bool Complete);

/// <summary>
/// Backups (brief §8.18, Py-D15): VACUUM INTO both stores into &lt;backup_dir&gt;\yyyy-MM-dd_HHmmss\, PRAGMA quick_check on
/// each copy, then backup.json written last (only a folder with it counts as complete). Kept: the newest keep_weekly
/// plus the newest of each of the last keep_monthly months. Incomplete folders older than a day are removed.
/// </summary>
public static class Backups
{
    public const string Marker = "backup.json";
    private const string Format = "yyyy-MM-dd_HHmmss";

    public static BackupInfo Create(RawStore raw, Archive archive, string backupDir, DateTimeOffset now, string why)
    {
        var dir = Path.Combine(backupDir, now.UtcDateTime.ToString(Format, CultureInfo.InvariantCulture));
        if (Directory.Exists(dir)) throw new IOException($"backup folder already exists: {dir}");
        Directory.CreateDirectory(dir);
        var rawPath = Path.Combine(dir, "raw.sqlite");
        var archivePath = Path.Combine(dir, "archive.sqlite");
        raw.VacuumInto(rawPath);
        archive.VacuumInto(archivePath);
        foreach (var p in new[] { rawPath, archivePath })
        {
            using var c = Db.OpenReadOnly(p);
            var check = c.Scalar("PRAGMA quick_check") as string;
            if (check != "ok") throw new IOException($"backup copy {p} fails quick_check: {check}");
        }
        var bytes = new FileInfo(rawPath).Length + new FileInfo(archivePath).Length;
        File.WriteAllText(Path.Combine(dir, Marker), JsonSerializer.Serialize(new
        {
            created = Iso.Utc(now), why, tool = RawStore.ToolVersion, raw_bytes = new FileInfo(rawPath).Length,
            archive_bytes = new FileInfo(archivePath).Length, quick_check = "ok",
        }));
        return new BackupInfo(dir, now.UtcDateTime, bytes, true);
    }

    /// <summary>A backup now, then the retention applied.</summary>
    public static (BackupInfo Info, List<string> Removed) CreateAndPrune(RawStore raw, Archive archive, Config.AppConfig cfg, DateTimeOffset now, string why)
    {
        var b = Create(raw, archive, cfg.Paths.BackupDir, now, why);
        return (b, Prune(cfg.Paths.BackupDir, cfg.Sync.KeepWeekly, cfg.Sync.KeepMonthly, now));
    }

    public static List<BackupInfo> List(string backupDir)
    {
        var list = new List<BackupInfo>();
        if (!Directory.Exists(backupDir)) return list;
        foreach (var d in Directory.GetDirectories(backupDir))
        {
            if (!DateTime.TryParseExact(Path.GetFileName(d), Format, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var at)) continue;
            var bytes = Directory.GetFiles(d).Sum(f => new FileInfo(f).Length);
            list.Add(new BackupInfo(d, at, bytes, File.Exists(Path.Combine(d, Marker))));
        }
        return list.OrderByDescending(b => b.CreatedUtc).ToList();
    }

    /// <summary>The complete backups to keep: the newest <paramref name="weekly"/>, plus the newest of each of the last <paramref name="monthly"/> months.</summary>
    public static HashSet<string> Keep(IReadOnlyList<BackupInfo> all, int weekly, int monthly)
    {
        var complete = all.Where(b => b.Complete).OrderByDescending(b => b.CreatedUtc).ToList();
        var keep = complete.Take(weekly).Select(b => b.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var g in complete.GroupBy(b => (b.CreatedUtc.Year, b.CreatedUtc.Month)).Take(monthly))
            keep.Add(g.First().Path);
        return keep;
    }

    /// <summary>Deletes backups outside the retention, and incomplete ones older than a day. Returns the deleted paths.</summary>
    public static List<string> Prune(string backupDir, int weekly, int monthly, DateTimeOffset now)
    {
        var all = List(backupDir);
        var keep = Keep(all, weekly, monthly);
        var gone = new List<string>();
        foreach (var b in all)
        {
            var drop = b.Complete ? !keep.Contains(b.Path) : now.UtcDateTime - b.CreatedUtc > TimeSpan.FromDays(1);
            if (!drop) continue;
            Directory.Delete(b.Path, recursive: true);
            gone.Add(b.Path);
        }
        return gone;
    }
}
