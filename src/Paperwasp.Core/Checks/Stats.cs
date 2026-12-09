using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Paperwasp.Storage;

namespace Paperwasp.Checks;

/// <summary>
/// <c>paperwasp stats</c>: everything measurable about the crawler, the raw store and the archive, read-only and offline.
/// Sections: overview, crawl progress, runs, requests (by kind, status, class, response times, sizes, hour of day, day),
/// pacing and connection events from the logs, the work queue, the raw store, the archive's content (boards, topics,
/// posts by year and collection, versions and edits, quotes, links and domains, media, attachments, members,
/// top posters, longest topics), and disk use.
/// </summary>
public static class Stats
{
    public sealed record Section(string Title, List<string> Lines);

    private static string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);
    private static string N(double v, string f = "0.0") => v.ToString(f, CultureInfo.InvariantCulture);

    /// <summary>"12.3 MB", "456 KB", "789 B".</summary>
    public static string Size(double bytes) => bytes switch
    {
        >= 1L << 30 => N(bytes / (1L << 30), "0.00") + " GB",
        >= 1L << 20 => N(bytes / (1L << 20), "0.0") + " MB",
        >= 1L << 10 => N(bytes / (1L << 10), "0") + " KB",
        _ => N((long)bytes) + " B",
    };

    public static string Dur(TimeSpan t) =>
        t.TotalDays >= 1 ? $"{(int)t.TotalDays} d {t.Hours} h {t.Minutes:00} min"
        : t.TotalHours >= 1 ? $"{(int)t.TotalHours} h {t.Minutes:00} min"
        : t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes} min {t.Seconds:00} s"
        : $"{t.TotalSeconds:0.0} s";

    /// <summary>A bar of width cells for value/max, in eighth-blocks.</summary>
    public static string Bar(double value, double max, int width = 24)
    {
        if (max <= 0 || value <= 0) return new string('·', width);
        const string parts = " ▏▎▍▌▋▊▉";
        var eighths = Math.Max(1, (int)Math.Round(Math.Clamp(value / max, 0, 1) * width * 8));
        var s = new string('█', eighths / 8) + (eighths % 8 > 0 ? parts[eighths % 8].ToString() : "");
        return s + new string('·', width - s.Length);
    }

    public static double Percentile(IReadOnlyList<double> sorted, double p)
    {
        if (sorted.Count == 0) return 0;
        var i = (sorted.Count - 1) * p;
        var lo = (int)Math.Floor(i);
        var hi = (int)Math.Ceiling(i);
        return sorted[lo] + (sorted[hi] - sorted[lo]) * (i - lo);
    }

    private static DateTimeOffset? T(string? iso) =>
        iso is not null && DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    private static bool HasTable(SqliteConnection c, string t) =>
        c.Long("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = $t", ("$t", t)) > 0;

    private static List<T> Rows<T>(SqliteConnection c, string sql, Func<SqliteDataReader, T> f, params (string, object?)[] args)
    {
        var list = new List<T>();
        using var cmd = c.Cmd(sql, args);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(f(r));
        return list;
    }

    /// <summary>A table with right-aligned numbers: rows of cells, the first column left-aligned.</summary>
    public static List<string> Table(IReadOnlyList<string> header, IEnumerable<IReadOnlyList<string>> rows, string indent = "  ")
    {
        var all = new List<IReadOnlyList<string>> { header };
        all.AddRange(rows);
        var widths = Enumerable.Range(0, header.Count).Select(i => all.Max(r => i < r.Count ? r[i].Length : 0)).ToArray();
        string Line(IReadOnlyList<string> r) => indent + string.Join("  ", r.Select((cell, i) => i == 0 ? cell.PadRight(widths[i]) : cell.PadLeft(widths[i]))).TrimEnd();
        var lines = new List<string> { Line(header), indent + string.Join("  ", widths.Select(w => new string('─', w))) };
        lines.AddRange(all.Skip(1).Select(Line));
        return lines;
    }

    public sealed record Inputs(string ArchivePath, string RawPath, string DataDir, string? BackupDir, int PostsPerPage, double SecondsPerRequest,
        DateTimeOffset Now, int Top = 10);

    public static List<Section> Build(Inputs inp)
    {
        var sections = new List<Section>();
        if (!File.Exists(inp.ArchivePath))
        {
            sections.Add(new("Overview", ["No archive yet: nothing has been fetched."]));
            return sections;
        }
        using var a = Db.OpenReadOnly(inp.ArchivePath);
        using var raw = File.Exists(inp.RawPath) ? Db.OpenReadOnly(inp.RawPath) : null;
        var content = HasTable(a, "posts");

        sections.Add(Overview(a, raw, content));
        if (content) sections.Add(Progress(a, inp));
        sections.Add(Runs(a));
        sections.AddRange(Requests(a));
        sections.Add(Logs(inp.DataDir));
        sections.Add(Queue(a, inp.Top));
        if (raw is not null) sections.Add(RawStore(raw));
        if (content)
        {
            sections.Add(Boards(a));
            sections.Add(Topics(a, inp.Top));
            sections.Add(Posts(a, inp.Top));
            sections.Add(Versions(a));
            sections.Add(QuotesLinksMedia(a, inp.Top));
            sections.Add(Attachments(a, inp.Top));
            sections.Add(Members(a, inp.Top));
        }
        sections.Add(Disk(inp));
        return sections;
    }

    // ---- overview and progress ------------------------------------------------------------------

    private static Section Overview(SqliteConnection a, SqliteConnection? raw, bool content)
    {
        var l = new List<string>();
        var runs = a.Long("SELECT count(*) FROM crawl_runs");
        var req = a.Long("SELECT count(*) FROM fetch_log");
        var bytes = a.Long("SELECT coalesce(sum(bytes), 0) FROM fetch_log");
        var first = a.Scalar("SELECT min(fetched_at) FROM fetch_log") as string;
        var last = a.Scalar("SELECT max(fetched_at) FROM fetch_log") as string;
        l.Add($"Requests to the forum: {N(req)} in {N(runs)} run(s), {Size(bytes)} received" +
              (first is null ? "" : $", from {first} to {last}"));
        if (raw is not null)
            l.Add($"Raw store: {N(raw.Long("SELECT count(*) FROM responses"))} responses, {N(raw.Long("SELECT count(*) FROM blobs"))} distinct bodies");
        if (content)
        {
            l.Add($"Archive: {N(a.Long("SELECT count(*) FROM boards"))} boards, {N(a.Long("SELECT count(*) FROM topics"))} topics, " +
                  $"{N(a.Long("SELECT count(*) FROM posts"))} posts ({N(a.Long("SELECT count(*) FROM post_versions"))} versions), " +
                  $"{N(a.Long("SELECT count(*) FROM members"))} members, {N(a.Long("SELECT count(*) FROM attachments"))} attachments");
            if (a.Scalar("SELECT value FROM extract_state WHERE key = 'parser_version'") is string pv) l.Add($"Parsers: {pv}");
            if (a.Scalar("SELECT value FROM extract_state WHERE key = 'last_raw_id'") is string lr) l.Add($"Tables built up to raw response {lr}");
        }
        return new("Overview", l);
    }

    private static Section Progress(SqliteConnection a, Inputs inp)
    {
        var l = new List<string>();
        var pp = inp.PostsPerPage;
        var total = a.Long("SELECT coalesce(sum((replies + 1 + $pp - 1) / $pp), 0) FROM topics WHERE replies IS NOT NULL AND coalesce(is_moved, 0) = 0", ("$pp", pp));
        var done = a.Long("SELECT count(*) FROM work_queue WHERE kind = 'topic' AND status IN ('done', 'not_found')");
        var listed = a.Long("SELECT count(*) FROM topics WHERE last_listing_raw_id IS NOT NULL");
        var withPosts = a.Long("SELECT count(DISTINCT topic_id) FROM posts");
        var posts = a.Long("SELECT count(*) FROM posts");
        var expected = a.Long("SELECT coalesce(sum(replies + 1), 0) FROM topics WHERE replies IS NOT NULL AND coalesce(is_moved, 0) = 0");
        var boardsWalked = a.Long("SELECT count(DISTINCT board_id) FROM topics WHERE last_listing_raw_id IS NOT NULL");
        var boards = a.Long("SELECT count(*) FROM boards WHERE is_redirect = 0");
        void Row(string what, long d, long t) =>
            l.Add($"  {what,-14} {Bar(d, t)} {N(d),9} / {N(t),-9} {(t > 0 ? N(100.0 * d / t, "0.0") : "0.0"),5}%");
        Row("boards walked", boardsWalked, boards);
        Row("topic pages", done, total);
        Row("topics", withPosts, listed);
        Row("posts", posts, expected);
        var posters = a.Long("SELECT count(DISTINCT author_id) FROM posts WHERE author_id IS NOT NULL");
        var profiles = HasTable(a, "member_profiles") ? a.Long("SELECT count(*) FROM member_profiles") : 0;
        Row("profiles", profiles, posters);
        var left = Math.Max(0, total - done);
        if (left > 0)
        {
            var rate = MeasuredSecondsPerPage(a) ?? inp.SecondsPerRequest;
            l.Add($"  {N(left)} topic page(s) to go: about {Dur(TimeSpan.FromSeconds(left * rate))} at {N(rate, "0.00")} s a page " +
                  $"(finishing around {inp.Now.AddSeconds(left * rate).ToLocalTime():ddd d MMM HH:mm})");
        }
        return new("Crawl progress", l);
    }

    /// <summary>
    /// Typical seconds from one request to the next in the newest run that sent at least 50: the median, so a spell of
    /// slow-down or a back-off doesn't skew the estimate.
    /// </summary>
    private static double? MeasuredSecondsPerPage(SqliteConnection a)
    {
        var run = a.Scalar("SELECT run_id FROM fetch_log GROUP BY run_id HAVING count(*) >= 50 ORDER BY run_id DESC LIMIT 1");
        if (run is null) return null;
        var at = Rows(a, "SELECT fetched_at FROM fetch_log WHERE run_id = $r ORDER BY id", x => T(x.GetString(0)), ("$r", run))
            .Where(t => t is not null).Select(t => t!.Value).ToList();
        var steps = at.Zip(at.Skip(1), (p, q) => (q - p).TotalSeconds).Where(s => s is > 0 and < 600).Order().ToList();
        return steps.Count >= 10 ? Percentile(steps, 0.5) : null;
    }

    // ---- runs and requests -------------------------------------------------------------------------

    private static Section Runs(SqliteConnection a)
    {
        var rows = Rows(a, """
            SELECT r.id, r.kind, r.status, r.started_at, r.ended_at, count(f.id), coalesce(sum(f.bytes), 0), avg(f.duration),
                   coalesce(r.stop_reason, '')
            FROM crawl_runs r LEFT JOIN fetch_log f ON f.run_id = r.id GROUP BY r.id ORDER BY r.id
            """, r => (Id: r.GetInt64(0), Kind: r.GetString(1), Status: r.GetString(2), Start: T(r.GetString(3)), End: T(r.NullableString(4)),
                Req: r.GetInt64(5), Bytes: r.GetInt64(6), Avg: r.NullableDouble(7), Why: r.GetString(8)));
        var l = new List<string>();
        if (rows.Count == 0) return new("Runs", ["No runs yet."]);
        var byStatus = rows.GroupBy(r => r.Status).Select(g => $"{g.Key} {g.Count()}");
        var wall = rows.Where(r => r.Start is not null && r.End is not null).Sum(r => (r.End!.Value - r.Start!.Value).TotalSeconds);
        l.Add($"{N(rows.Count)} run(s): {string.Join(", ", byStatus)}; {Dur(TimeSpan.FromSeconds(wall))} of running time in all");
        l.AddRange(Table(["run", "kind", "status", "started (UTC)", "took", "requests", "received", "req/h", "avg resp", "note"],
            rows.Select(r =>
            {
                var took = r.Start is { } s && r.End is { } e ? e - s : (TimeSpan?)null;
                var perHour = took is { TotalHours: > 0 } t ? r.Req / t.TotalHours : 0;
                return (IReadOnlyList<string>)[$"#{r.Id}", r.Kind, r.Status, r.Start?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "",
                    took is { } tk ? Dur(tk) : "running", N(r.Req), Size(r.Bytes), perHour > 0 ? N((long)perHour) : "",
                    r.Avg is { } av ? N(av, "0.00") + " s" : "", r.Why.Length > 40 ? r.Why[..39] + "…" : r.Why];
            })));
        return new("Runs", l);
    }

    private static IEnumerable<Section> Requests(SqliteConnection a)
    {
        var all = Rows(a, "SELECT kind, status, rclass, bytes, duration, fetched_at, run_id FROM fetch_log ORDER BY id",
            r => (Kind: r.GetString(0), Status: r.GetInt32(1), Class: r.GetString(2), Bytes: r.GetInt64(3), Dur: r.NullableDouble(4),
                At: r.GetString(5), Run: r.NullableLong(6)));
        if (all.Count == 0) { yield return new("Requests", ["No requests yet."]); yield break; }

        // by kind
        var l = new List<string>();
        l.AddRange(Table(["kind", "requests", "share", "received", "avg size", "min", "median", "p95", "max", "mean"],
            all.GroupBy(r => r.Kind).OrderByDescending(g => g.Count()).Select(g =>
            {
                var d = g.Where(x => x.Dur is not null).Select(x => x.Dur!.Value).Order().ToList();
                return (IReadOnlyList<string>)[g.Key, N(g.Count()), N(100.0 * g.Count() / all.Count, "0.0") + "%", Size(g.Sum(x => x.Bytes)),
                    Size(g.Average(x => x.Bytes)), S(d.FirstOrDefault()), S(Percentile(d, 0.5)), S(Percentile(d, 0.95)), S(d.LastOrDefault()),
                    S(d.Count > 0 ? d.Average() : 0)];
            })));
        yield return new("Requests by page type (sizes as received, response times in seconds)", l);

        // status and class
        l = [];
        l.Add("HTTP status: " + string.Join("   ", all.GroupBy(r => r.Status).OrderBy(g => g.Key).Select(g => $"{(g.Key == 0 ? "no response" : g.Key)} ×{N(g.Count())}")));
        l.Add("Response class: " + string.Join("   ", all.GroupBy(r => r.Class).OrderByDescending(g => g.Count()).Select(g => $"{g.Key} ×{N(g.Count())}")));
        var largest = all.MaxBy(r => r.Bytes);
        var smallest = all.Where(r => r.Bytes > 0).MinBy(r => r.Bytes);
        l.Add($"Largest response {Size(largest.Bytes)} ({largest.Kind}); smallest {Size(smallest.Bytes)} ({smallest.Kind}); " +
              $"mean {Size(all.Average(r => r.Bytes))}");
        yield return new("Statuses and classes", l);

        // response times
        var ds = all.Where(r => r.Dur is not null).Select(r => r.Dur!.Value).Order().ToList();
        l = [];
        if (ds.Count > 0)
        {
            l.Add($"{N(ds.Count)} timed responses: min {S(ds[0])}, p10 {S(Percentile(ds, 0.1))}, median {S(Percentile(ds, 0.5))}, " +
                  $"p90 {S(Percentile(ds, 0.9))}, p99 {S(Percentile(ds, 0.99))}, max {S(ds[^1])}, mean {S(ds.Average())}");
            double[] edges = [0.25, 0.4, 0.5, 0.75, 1, 1.5, 2, 3, 5, double.PositiveInfinity];
            var counts = new long[edges.Length];
            foreach (var d in ds) counts[Array.FindIndex(edges, e => d < e)]++;
            var max = counts.Max();
            var lo = 0.0;
            for (var i = 0; i < edges.Length; i++)
            {
                var label = double.IsPositiveInfinity(edges[i]) ? $"≥ {N(lo, "0.##")} s" : $"{N(lo, "0.00")}–{N(edges[i], "0.00")} s";
                if (counts[i] > 0) l.Add($"  {label,-12} {Bar(counts[i], max, 30)} {N(counts[i]),7}  {N(100.0 * counts[i] / ds.Count, "0.0"),5}%");
                lo = edges[i];
            }
        }
        // gaps kept between requests (start to start minus the response) within a run
        var gaps = new List<double>();
        for (var i = 1; i < all.Count; i++)
        {
            if (all[i].Run != all[i - 1].Run || T(all[i].At) is not { } b || T(all[i - 1].At) is not { } p) continue;
            var g = (b - p).TotalSeconds - (all[i - 1].Dur ?? 0);
            if (g is > 0 and < 600) gaps.Add(g);
        }
        gaps.Sort();
        if (gaps.Count > 0)
            l.Add($"Gaps between requests: median {N(Percentile(gaps, 0.5), "0.0")} s, p90 {N(Percentile(gaps, 0.9), "0.0")} s, max {N(gaps[^1], "0.0")} s " +
                  "(from whole-second timestamps, so ±1 s; gaps over 10 min are back-offs or breaks and left out; the 2 s floor is enforced in code before each request)");
        yield return new("Response times and pacing", l);

        // hour of day and days
        l = ["Requests by hour of day (UTC):"];
        var hours = all.Select(r => T(r.At)).Where(t => t is not null).GroupBy(t => t!.Value.Hour).ToDictionary(g => g.Key, g => (long)g.Count());
        var hmax = hours.Values.DefaultIfEmpty(0).Max();
        for (var h = 0; h < 24; h++)
        {
            var n = hours.GetValueOrDefault(h);
            if (n > 0) l.Add($"  {h:00}:00  {Bar(n, hmax, 30)} {N(n),7}");
        }
        var days = all.Select(r => T(r.At)).Where(t => t is not null).GroupBy(t => t!.Value.UtcDateTime.Date)
            .OrderBy(g => g.Key).Select(g => (Day: g.Key, N: (long)g.Count())).ToList();
        var dmax = days.Select(d => d.N).DefaultIfEmpty(0).Max();
        l.Add("Requests by day (UTC):");
        foreach (var d in days.TakeLast(30)) l.Add($"  {d.Day:yyyy-MM-dd ddd}  {Bar(d.N, dmax, 30)} {N(d.N),7}");
        yield return new("When", l);
    }

    private static string S(double seconds) => N(seconds, "0.00");

    /// <summary>Events from the run logs (they hold what the database doesn't: pacing changes, reconnects, re-logins).</summary>
    private static Section Logs(string dataDir)
    {
        var dir = Path.Combine(dataDir, "logs");
        var l = new List<string>();
        if (!Directory.Exists(dir)) return new("From the logs", ["No logs yet."]);
        var files = Directory.GetFiles(dir, "*.txt").Order(StringComparer.Ordinal).ToList();
        long gets = 0, newConn = 0, slower = 0, normal = 0, guest = 0, setAside = 0, gaveUp = 0, warn = 0, error = 0, refused = 0, ctrlC = 0, catchups = 0;
        double setupSum = 0, maxMult = 1;
        var mult = new Regex(@"delay x([\d.]+)", RegexOptions.Compiled);
        var setup = new Regex(@"\[new connection ([\d.]+) s\]", RegexOptions.Compiled);
        foreach (var f in files)
        {
            using var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var rd = new StreamReader(fs);
            while (rd.ReadLine() is { } line)
            {
                if (line.Contains(" GET ", StringComparison.Ordinal) || line.Contains(" POST ", StringComparison.Ordinal)) gets++;
                if (setup.Match(line) is { Success: true } sm) { newConn++; setupSum += double.Parse(sm.Groups[1].Value, CultureInfo.InvariantCulture); }
                if (line.Contains("server slower", StringComparison.Ordinal))
                {
                    slower++;
                    if (mult.Match(line) is { Success: true } m) maxMult = Math.Max(maxMult, double.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture));
                }
                if (line.Contains("back to normal", StringComparison.Ordinal)) normal++;
                if (line.Contains("guest page", StringComparison.Ordinal)) guest++;
                if (line.Contains("set aside ", StringComparison.Ordinal)) setAside++;
                if (line.Contains("giving up on", StringComparison.Ordinal)) gaveUp++;
                if (line.Contains("refused", StringComparison.OrdinalIgnoreCase)) refused++;
                if (line.Contains("Ctrl+C", StringComparison.Ordinal)) ctrlC++;
                if (line.Contains("tables caught up", StringComparison.Ordinal)) catchups++;
                if (line.Contains(" WARN ", StringComparison.Ordinal)) warn++;
                if (line.Contains(" ERROR ", StringComparison.Ordinal)) error++;
            }
        }
        l.Add($"{files.Count} log file(s), {N(gets)} request lines");
        l.Add($"Pacing: slowed down {N(slower)} time(s) (highest ×{N(maxMult, "0.##")}), back to normal {N(normal)} time(s)");
        l.Add($"New connections logged: {N(newConn)}" + (newConn > 0 ? $" (mean setup {N(setupSum / newConn, "0.00")} s; logged since D18)" : " (logged since D18)"));
        l.Add($"Session expiries (guest pages): {N(guest)}; pages set aside: {N(setAside)}; given up: {N(gaveUp)}; refusals: {N(refused)}; Ctrl+C stops: {N(ctrlC)}");
        l.Add($"Table catch-ups: {N(catchups)}; warnings: {N(warn)}; errors: {N(error)}");
        return new("From the logs", l);
    }

    private static Section Queue(SqliteConnection a, int top)
    {
        var l = new List<string>();
        var rows = Rows(a, "SELECT kind, status, count(*) FROM work_queue GROUP BY kind, status", r => (r.GetString(0), r.GetString(1), r.GetInt64(2)));
        if (rows.Count == 0) return new("Work queue", ["Empty."]);
        string[] statuses = ["done", "not_found", "pending", "in_progress", "parse_failed", "failed"];
        l.AddRange(Table(["kind", .. statuses, "total"], rows.GroupBy(r => r.Item1).OrderBy(g => g.Key).Select(g =>
            (IReadOnlyList<string>)[g.Key, .. statuses.Select(s => N(g.Where(x => x.Item2 == s).Sum(x => x.Item3))), N(g.Sum(x => x.Item3))])));
        var waiting = a.Long("SELECT count(*) FROM work_queue WHERE status = 'pending' AND next_due IS NOT NULL");
        if (waiting > 0) l.Add($"Set aside, waiting for a retry: {N(waiting)}");
        var bad = Rows(a, $"""
            SELECT url, status, attempts, coalesce(last_error, '') FROM work_queue WHERE status IN ('failed', 'parse_failed') ORDER BY updated_at DESC LIMIT {top}
            """, r => $"  {r.GetString(1)} after {r.GetInt32(2)} attempt(s): {r.GetString(0)} ({Short(r.GetString(3), 70)})");
        if (bad.Count > 0) { l.Add("Failed pages (newest first):"); l.AddRange(bad); }
        return new("Work queue", l);
    }

    private static string Short(string s, int n) => s.Length > n ? s[..(n - 1)] + "…" : s;

    // ---- raw store ---------------------------------------------------------------------------------

    private static Section RawStore(SqliteConnection r)
    {
        var l = new List<string>();
        var responses = r.Long("SELECT count(*) FROM responses");
        var blobs = r.Long("SELECT count(*) FROM blobs");
        var rawBytes = r.Long("SELECT coalesce(sum(raw_len), 0) FROM blobs");
        var stored = r.Long("SELECT coalesce(sum(length(data)), 0) FROM blobs");
        var served = r.Long("SELECT coalesce(sum(body_len), 0) FROM responses");
        l.Add($"{N(responses)} responses, {N(blobs)} distinct bodies ({N(responses - blobs)} duplicates stored once)");
        l.Add($"Bodies: {Size(served)} as served -> {Size(rawBytes)} distinct -> {Size(stored)} compressed (zstd): " +
              $"{(stored > 0 ? N((double)rawBytes / stored, "0.0") : "-")}× smaller; {(served > 0 ? N(100.0 * stored / served, "0.0") : "0")}% of what was served");
        var dicts = r.Long("SELECT count(*) FROM dictionaries");
        l.Add($"Compression dictionaries: {N(dicts)}; bodies using one: {N(r.Long("SELECT count(*) FROM blobs WHERE dict_id IS NOT NULL"))}");
        l.Add($"Redacted bodies (session values masked): {N(r.Long("SELECT count(*) FROM responses WHERE redacted = 1"))}");
        l.AddRange(Table(["kind", "responses", "as served", "avg", "compressed", "ratio"], Rows(r, """
            SELECT x.kind, count(*), sum(x.body_len), avg(x.body_len), coalesce(sum(length(b.data)), 0), coalesce(sum(b.raw_len), 0)
            FROM responses x LEFT JOIN blobs b ON b.sha256 = x.body_sha256 GROUP BY x.kind ORDER BY count(*) DESC
            """, q => (IReadOnlyList<string>)[q.GetString(0), N(q.GetInt64(1)), Size(q.GetInt64(2)), Size(q.GetDouble(3)), Size(q.GetInt64(4)),
                q.GetInt64(4) > 0 ? N((double)q.GetInt64(5) / q.GetInt64(4), "0.0") + "×" : "-"])));
        l.Add("SMF versions seen: " + string.Join(", ", Rows(r, "SELECT coalesce(smf_version, '-'), count(*) FROM responses GROUP BY 1 ORDER BY 2 DESC",
            q => $"{q.GetString(0)} ×{N(q.GetInt64(1))}")));
        l.Add("Tool versions: " + string.Join(", ", Rows(r, "SELECT tool_version, count(*) FROM responses GROUP BY 1 ORDER BY 2 DESC",
            q => $"{q.GetString(0)} ×{N(q.GetInt64(1))}")));
        l.Add("Served to member: " + string.Join(", ", Rows(r, "SELECT coalesce(member_id, -1), count(*) FROM responses GROUP BY 1 ORDER BY 2 DESC",
            q => $"{(q.GetInt64(0) < 0 ? "none (not an SMF page)" : q.GetInt64(0) == 0 ? "guest" : q.GetInt64(0).ToString(CultureInfo.InvariantCulture))} ×{N(q.GetInt64(1))}")));
        return new("Raw store", l);
    }

    // ---- archive content ---------------------------------------------------------------------------

    private static Section Boards(SqliteConnection a)
    {
        var l = new List<string>();
        l.Add($"{N(a.Long("SELECT count(*) FROM categories"))} categories, {N(a.Long("SELECT count(*) FROM boards"))} boards " +
              $"({N(a.Long("SELECT count(*) FROM boards WHERE parent_id IS NOT NULL"))} child boards, {N(a.Long("SELECT count(*) FROM boards WHERE is_redirect = 1"))} redirect)");
        var rows = Rows(a, """
            SELECT b.id, b.name, b.collection, coalesce(b.parent_id, 0), b.is_redirect,
              (SELECT count(*) FROM topics t WHERE t.board_id = b.id),
              (SELECT coalesce(sum(t.replies + 1), 0) FROM topics t WHERE t.board_id = b.id AND coalesce(t.is_moved, 0) = 0),
              (SELECT count(*) FROM posts p WHERE p.board_id = b.id),
              coalesce(b.index_topics, 0), coalesce(b.index_posts, 0),
              (SELECT coalesce(sum(t.views), 0) FROM topics t WHERE t.board_id = b.id)
            FROM boards b
            ORDER BY b.category_id, coalesce((SELECT p.display_order FROM boards p WHERE p.id = b.parent_id), b.display_order),
                     coalesce(b.parent_id, b.id), b.parent_id IS NOT NULL, b.display_order, b.id
            """, r => (Id: r.GetInt64(0), Name: r.GetString(1), Coll: r.GetString(2), Parent: r.GetInt64(3), Redirect: r.GetInt64(4) != 0,
                Topics: r.GetInt64(5), Listed: r.GetInt64(6), Posts: r.GetInt64(7), IdxT: r.GetInt64(8), IdxP: r.GetInt64(9), Views: r.GetInt64(10)));
        var maxListed = rows.Select(r => r.Listed).DefaultIfEmpty(1).Max();
        l.AddRange(Table(["board", "coll.", "topics", "posts (listed)", "archived", "done", "views", "share of posts"],
            rows.Where(r => !r.Redirect).Select(r => (IReadOnlyList<string>)[
                $"{(r.Parent > 0 ? "  └ " : "")}{r.Id} {Short(r.Name, 34)}", r.Coll, N(r.Topics), N(r.Listed), N(r.Posts),
                r.Listed > 0 ? N(100.0 * r.Posts / r.Listed, "0") + "%" : "", N(r.Views), Bar(r.Listed, maxListed, 16)])));
        return new("Boards", l);
    }

    private static Section Topics(SqliteConnection a, int top)
    {
        var l = new List<string>();
        l.Add($"{N(a.Long("SELECT count(*) FROM topics"))} topics: {N(a.Long("SELECT count(*) FROM topics WHERE is_sticky = 1"))} sticky, " +
              $"{N(a.Long("SELECT count(*) FROM topics WHERE is_locked = 1"))} locked, {N(a.Long("SELECT count(*) FROM topics WHERE has_poll = 1"))} with a poll, " +
              $"{N(a.Long("SELECT count(*) FROM topics WHERE is_moved = 1"))} moved stubs, {N(a.Long("SELECT count(*) FROM topics WHERE starter_id IS NULL"))} started by a guest");
        l.Add($"Views in all: {N(a.Long("SELECT coalesce(sum(views), 0) FROM topics"))}; replies in all: {N(a.Long("SELECT coalesce(sum(replies), 0) FROM topics"))}");
        var sizes = Rows(a, "SELECT replies + 1 FROM topics WHERE replies IS NOT NULL", r => (double)r.GetInt64(0)).Order().ToList();
        if (sizes.Count > 0)
            l.Add($"Posts per topic: median {N(Percentile(sizes, 0.5), "0")}, mean {N(sizes.Average(), "0.0")}, p90 {N(Percentile(sizes, 0.9), "0")}, " +
                  $"p99 {N(Percentile(sizes, 0.99), "0")}, max {N((long)sizes[^1])}; with no replies: {N(sizes.Count(s => s == 1))}");
        l.Add("Longest topics:");
        l.AddRange(Table(["topic", "board", "posts", "views", "subject"], Rows(a, $"""
            SELECT id, board_id, replies + 1, coalesce(views, 0), subject FROM topics WHERE replies IS NOT NULL ORDER BY replies DESC LIMIT {top}
            """, r => (IReadOnlyList<string>)[r.GetInt64(0).ToString(CultureInfo.InvariantCulture), r.GetInt64(1).ToString(CultureInfo.InvariantCulture),
                N(r.GetInt64(2)), N(r.GetInt64(3)), Short(r.GetString(4), 50)])));
        l.Add("Most viewed:");
        l.AddRange(Table(["topic", "views", "posts", "subject"], Rows(a, $"""
            SELECT id, coalesce(views, 0), coalesce(replies, 0) + 1, subject FROM topics ORDER BY views DESC LIMIT {top}
            """, r => (IReadOnlyList<string>)[r.GetInt64(0).ToString(CultureInfo.InvariantCulture), N(r.GetInt64(1)), N(r.GetInt64(2)), Short(r.GetString(3), 50)])));
        return new("Topics", l);
    }

    private static Section Posts(SqliteConnection a, int top)
    {
        var l = new List<string>();
        var total = a.Long("SELECT count(*) FROM posts");
        if (total == 0) return new("Posts", ["No posts archived yet (they come with the topic crawl)."]);
        l.Add($"{N(total)} posts in {N(a.Long("SELECT count(DISTINCT topic_id) FROM posts"))} topics, from " +
              $"{a.Scalar("SELECT min(posted_utc) FROM posts")} to {a.Scalar("SELECT max(posted_utc) FROM posts")}");
        l.Add("By collection: " + string.Join(", ", Rows(a, "SELECT coalesce(collection, '-'), count(*) FROM posts GROUP BY 1 ORDER BY 2 DESC",
            r => $"{r.GetString(0)} {N(r.GetInt64(1))}")));
        l.Add($"Guest-authored: {N(a.Long("SELECT count(*) FROM posts WHERE author_id IS NULL"))}; ambiguous times (near midnight): " +
              $"{N(a.Long("SELECT count(*) FROM posts WHERE posted_ambiguous = 1"))}; missing: {N(a.Long("SELECT count(*) FROM posts WHERE missing_status IS NOT NULL"))}; " +
              $"own unapproved: {N(a.Long("SELECT count(*) FROM posts WHERE approved = 0"))}; ignored posters: {N(a.Long("SELECT count(*) FROM posts WHERE is_ignored = 1"))}");
        var lens = Rows(a, """
            SELECT length(v.body_text), length(v.body_text_noquotes) FROM posts p JOIN post_versions v ON v.msg_id = p.msg_id AND v.version = p.version
            """, r => (Full: (double)r.GetInt64(0), Own: (double)r.GetInt64(1)));
        var own = lens.Select(x => x.Own).Order().ToList();
        if (own.Count > 0)
            l.Add($"Text length (characters, quotes left out): median {N(Percentile(own, 0.5), "0")}, mean {N(own.Average(), "0")}, p99 {N(Percentile(own, 0.99), "0")}, " +
                  $"max {N((long)own[^1])}; {N(lens.Sum(x => (long)x.Full))} characters in all ({N(lens.Sum(x => (long)x.Own))} without quotes)");
        l.Add("Posts by year:");
        var years = Rows(a, "SELECT substr(posted_utc, 1, 4), count(*) FROM posts GROUP BY 1 ORDER BY 1", r => (Y: r.GetString(0), N: r.GetInt64(1)));
        var ymax = years.Select(y => y.N).DefaultIfEmpty(0).Max();
        foreach (var y in years) l.Add($"  {y.Y}  {Bar(y.N, ymax, 36)} {N(y.N),8}");
        l.Add("Posts by weekday and hour (UTC) of posting:");
        var wd = Rows(a, "SELECT strftime('%w', posted_utc), count(*) FROM posts GROUP BY 1", r => (D: int.Parse(r.GetString(0), CultureInfo.InvariantCulture), N: r.GetInt64(1)));
        var wmax = wd.Select(x => x.N).DefaultIfEmpty(0).Max();
        string[] names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        foreach (var d in wd.OrderBy(x => (x.D + 6) % 7)) l.Add($"  {names[d.D]}   {Bar(d.N, wmax, 36)} {N(d.N),8}");
        var hr = Rows(a, "SELECT CAST(substr(posted_utc, 12, 2) AS INTEGER), count(*) FROM posts GROUP BY 1 ORDER BY 1", r => (H: r.GetInt64(0), N: r.GetInt64(1)));
        var hrmax = hr.Select(x => x.N).DefaultIfEmpty(0).Max();
        const string ramp = " ▁▂▃▄▅▆▇█";
        l.Add("  hours 00-23: " + string.Concat(Enumerable.Range(0, 24).Select(h =>
            ramp[(int)Math.Round(8.0 * hr.FirstOrDefault(x => x.H == h).N / Math.Max(1, hrmax))])));
        l.Add("Top posters in the archive:");
        l.AddRange(Table(["member", "posts", "topics started (all listed)", "first post", "last post"], Rows(a, $"""
            SELECT p.author_id, max(p.author_name), count(*),
              (SELECT count(*) FROM topics t WHERE t.starter_id = p.author_id), min(p.posted_utc), max(p.posted_utc)
            FROM posts p WHERE p.author_id IS NOT NULL GROUP BY p.author_id ORDER BY count(*) DESC LIMIT {top}
            """, r => (IReadOnlyList<string>)[$"{r.GetInt64(0)} {Short(r.GetString(1), 24)}", N(r.GetInt64(2)), N(r.GetInt64(3)),
                r.GetString(4)[..10], r.GetString(5)[..10]])));
        return new("Posts", l);
    }

    private static Section Versions(SqliteConnection a)
    {
        var l = new List<string>();
        l.Add("Versions by kind: " + string.Join(", ", Rows(a, "SELECT change_kind, count(*) FROM post_versions GROUP BY 1 ORDER BY 2 DESC",
            r => $"{r.GetString(0)} {N(r.GetInt64(1))}")));
        l.Add($"Posts with more than one stored version: {N(a.Long("SELECT count(*) FROM posts WHERE version > 1"))}");
        l.Add($"Posts showing an edit marker: {N(a.Long("SELECT count(DISTINCT msg_id) FROM post_versions WHERE edit_utc IS NOT NULL"))}; " +
              $"with a reason: {N(a.Long("SELECT count(DISTINCT msg_id) FROM post_versions WHERE edit_reason IS NOT NULL AND edit_reason <> ''"))}; " +
              $"edited by someone else: {N(a.Long("""
                  SELECT count(DISTINCT v.msg_id) FROM post_versions v JOIN posts p ON p.msg_id = v.msg_id
                  WHERE v.edit_by IS NOT NULL AND v.edit_by <> p.author_name
                  """))}");
        l.Add("Parser versions in the stored versions: " + string.Join(", ", Rows(a, "SELECT parser_version, count(*) FROM post_versions GROUP BY 1",
            r => $"{r.GetString(0)} ×{N(r.GetInt64(1))}")));
        l.Add($"Signatures: {N(a.Long("SELECT count(*) FROM signatures"))} distinct ({N(a.Long("SELECT count(DISTINCT member_id) FROM signatures"))} members); " +
              $"poster detail changes observed: {N(a.Long("SELECT count(*) FROM member_observations"))}; moved posts: " +
              $"{N(a.Long("SELECT count(*) FROM (SELECT msg_id FROM post_locations GROUP BY msg_id HAVING count(*) > 1)"))}");
        if (HasTable(a, "missing_events"))
            l.Add($"Missing-post events: {N(a.Long("SELECT count(*) FROM missing_events"))} (detection arrives with the sync, milestone 8)");
        return new("Versions, edits and history", l);
    }

    private static Section QuotesLinksMedia(SqliteConnection a, int top)
    {
        var l = new List<string>();
        var quotes = a.Long("SELECT count(*) FROM quotes");
        l.Add($"Quotes: {N(quotes)} in {N(a.Long("SELECT count(DISTINCT msg_id) FROM quotes"))} posts; by depth: " +
              string.Join(", ", Rows(a, "SELECT depth, count(*) FROM quotes GROUP BY 1 ORDER BY 1", r => $"{r.GetInt64(0)}: {N(r.GetInt64(1))}")) +
              $"; linked to a quoted msg: {N(a.Long("SELECT count(*) FROM quotes WHERE quoted_msg_id IS NOT NULL"))}; " +
              $"quoting a msg not archived: {N(a.Long("SELECT count(*) FROM quotes q WHERE q.quoted_msg_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM posts p WHERE p.msg_id = q.quoted_msg_id)"))}");
        l.Add("Most quoted members:");
        l.AddRange(Table(["author", "times quoted"], Rows(a, $"""
            SELECT author, count(*) FROM quotes WHERE author IS NOT NULL AND author <> '' GROUP BY author ORDER BY 2 DESC LIMIT {top}
            """, r => (IReadOnlyList<string>)[Short(r.GetString(0), 30), N(r.GetInt64(1))])));
        l.Add($"Links: {N(a.Long("SELECT count(*) FROM post_links"))}; by kind: " + string.Join(", ",
            Rows(a, "SELECT kind, count(*) FROM post_links GROUP BY 1 ORDER BY 2 DESC", r => $"{r.GetString(0)} {N(r.GetInt64(1))}")));
        var hosts = Rows(a, "SELECT href FROM post_links WHERE kind = 'external'", r => r.GetString(0))
            .Select(h => Uri.TryCreate(h, UriKind.Absolute, out var u) ? u.Host.ToLowerInvariant() : null).Where(h => h is not null)
            .Select(h => h!.StartsWith("www.", StringComparison.Ordinal) ? h[4..] : h)
            .GroupBy(h => h).OrderByDescending(g => g.Count()).ToList();
        l.Add($"External sites linked: {N(hosts.Count)} distinct; most linked:");
        var hmax = hosts.Select(g => (long)g.Count()).DefaultIfEmpty(0).Max();
        foreach (var g in hosts.Take(top)) l.Add($"  {Short(g.Key, 34),-34} {Bar(g.Count(), hmax, 20)} {N(g.Count()),7}");
        l.Add($"Embedded media (URLs only, never fetched): {N(a.Long("SELECT count(*) FROM post_media"))}; by kind: " + string.Join(", ",
            Rows(a, "SELECT kind, count(*) FROM post_media GROUP BY 1 ORDER BY 2 DESC", r => $"{r.GetString(0)} {N(r.GetInt64(1))}")));
        l.Add($"Mentions: {N(a.Long("SELECT count(*) FROM post_mentions"))}");
        return new("Quotes, links and media", l);
    }

    private static Section Attachments(SqliteConnection a, int top)
    {
        var l = new List<string>();
        var n = a.Long("SELECT count(*) FROM attachments");
        l.Add($"{N(n)} attachments (metadata only) on {N(a.Long("SELECT count(DISTINCT msg_id) FROM attachments"))} posts; " +
              $"{N(a.Long("SELECT count(*) FROM attachments WHERE is_image = 1"))} images; {N(a.Long("SELECT count(*) FROM attachments WHERE inline = 1"))} shown inline; " +
              $"about {Size(a.Long("SELECT coalesce(sum(size_bytes), 0) FROM attachments"))} in all (sizes as rounded by SMF)");
        var largest = a.Scalar("SELECT name || ' (' || size_text || ')' FROM attachments ORDER BY size_bytes DESC LIMIT 1") as string;
        if (largest is not null) l.Add($"Largest: {largest}");
        l.Add($"Downloads/views counted: {N(a.Long("SELECT coalesce(sum(count), 0) FROM attachments"))}");
        var ext = Rows(a, "SELECT name FROM attachments", r => r.GetString(0))
            .Select(x => Path.GetExtension(x).TrimStart('.').ToLowerInvariant()).Select(x => x.Length == 0 ? "(none)" : x)
            .GroupBy(x => x).OrderByDescending(g => g.Count()).Take(top).ToList();
        if (ext.Count > 0) l.Add("By type: " + string.Join(", ", ext.Select(g => $"{g.Key} {N(g.Count())}")));
        return new("Attachments", l);
    }

    private static Section Members(SqliteConnection a, int top)
    {
        var l = new List<string>();
        var members = a.Long("SELECT count(*) FROM members");
        var posters = a.Long("SELECT count(DISTINCT author_id) FROM posts WHERE author_id IS NOT NULL");
        l.Add($"{N(members)} members known; {N(posters)} have archived posts; " +
              $"from the member list: {N(a.Long("SELECT count(*) FROM members WHERE listed_raw_id IS NOT NULL"))}");
        if (HasTable(a, "member_profiles"))
        {
            l.Add($"Profiles: {N(a.Long("SELECT count(*) FROM member_profiles"))} fetched, {N(a.Long("SELECT count(*) FROM member_versions"))} profile versions; " +
                  $"avatars: {string.Join(", ", Rows(a, "SELECT status, count(*) FROM avatars GROUP BY 1", r => $"{r.GetString(0)} {N(r.GetInt64(1))}").DefaultIfEmpty("none yet"))}");
            var regs = Rows(a, "SELECT substr(registered_on, 1, 4), count(*) FROM members WHERE registered_on IS NOT NULL AND registered_on <> '' GROUP BY 1 ORDER BY 1",
                r => (Y: r.GetString(0), N: r.GetInt64(1)));
            if (regs.Count > 0)
            {
                l.Add("Registrations by year (member list):");
                var rmax = regs.Max(x => x.N);
                foreach (var y in regs) l.Add($"  {y.Y}  {Bar(y.N, rmax, 36)} {N(y.N),8}");
            }
            var noPosts = a.Long("SELECT count(*) FROM members WHERE listed_raw_id IS NOT NULL AND coalesce(post_count, 0) = 0");
            if (members > 0) l.Add($"Members with no posts (member list): {N(noPosts)}");
        }
        l.Add("Member groups seen beside posts: " + string.Join(", ", Rows(a, $"""
            SELECT coalesce(nullif(group_name, ''), nullif(post_group, ''), '-'), count(DISTINCT member_id) FROM member_observations GROUP BY 1 ORDER BY 2 DESC LIMIT {top}
            """, r => $"{r.GetString(0)} {N(r.GetInt64(1))}")));
        return new("Members", l);
    }

    // ---- disk -----------------------------------------------------------------------------------------

    private static Section Disk(Inputs inp)
    {
        var l = new List<string>();
        long FileSize(string p) => File.Exists(p) ? new FileInfo(p).Length : 0;
        long DirSize(string p) => Directory.Exists(p) ? Directory.EnumerateFiles(p, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length) : 0;
        long Db(string p) => FileSize(p) + FileSize(p + "-wal") + FileSize(p + "-shm");
        var items = new List<(string, long)>
        {
            ("raw.sqlite", Db(inp.RawPath)),
            ("archive.sqlite", Db(inp.ArchivePath)),
            ("logs", DirSize(Path.Combine(inp.DataDir, "logs"))),
            ("diagnostics", DirSize(Path.Combine(inp.DataDir, "diagnostics"))),
            ("exports", DirSize(Path.Combine(inp.DataDir, "exports"))),
        };
        if (inp.BackupDir is { Length: > 0 } bd) items.Add(("backups", DirSize(bd)));
        var max = items.Max(i => i.Item2);
        foreach (var (name, size) in items) l.Add($"  {name,-15} {Bar(size, max, 24)} {Size(size),10}");
        try
        {
            var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(inp.DataDir))!);
            l.Add($"Free on {drive.Name}: {Size(drive.AvailableFreeSpace)} of {Size(drive.TotalSize)}");
        }
        catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException) { }
        return new("Disk", l);
    }
}
