using System.Globalization;
using System.Text;
using Paperwasp.Cli.Menu;
using Paperwasp.Config;

namespace Paperwasp.Cli;

public enum SettingKind { Bool, Int, Long, Double, String, Path, Enum, StringList, LongList }

public sealed record SettingDef(string Group, string Section, string Key, string Label, SettingKind Kind, string Hint,
    Func<AppConfig, string> Read, string[]? Choices = null)
{
    public string FullKey => $"{Section}.{Key}";
}

/// <summary>
/// `paperwasp settings [show [GROUP] | set SECTION.KEY VALUE]`: full interactive editor for config.toml
/// (every setting grouped by topic, live validation against AppConfig &amp; HardLimits, comments preserved).
/// </summary>
public static class SettingsCommand
{
    public static readonly string[] Groups =
    [
        "Mirror",
        "Pacing & HTTP",
        "Forum",
        "Sync & Backups",
        "Backoff & Limits",
        "Paths & Security",
    ];

    private static string F(double v) => v.ToString("0.####", CultureInfo.InvariantCulture);
    private static string I(long v) => v.ToString(CultureInfo.InvariantCulture);
    private static string B(bool v) => v ? "true" : "false";

    public static readonly IReadOnlyList<SettingDef> All =
    [
        // Mirror
        new("Mirror", "mirror", "live", "Live mirror during crawl/sync", SettingKind.Bool,
            "Build/update mirror HTML as pages arrive and download new attachments after each run", c => B(c.Mirror.Live)),
        new("Mirror", "mirror", "connections", "Download connections", SettingKind.Int,
            $"Parallel connections for mirror downloads (1..{HardLimits.MirrorMaxConnections}, hard cap)", c => I(c.Mirror.Connections)),
        new("Mirror", "mirror", "min_gap", "Minimum gap (s)", SettingKind.Double,
            $"Min delay per mirror connection in seconds (hard floor {HardLimits.MirrorGapFloor} s)", c => F(c.Mirror.MinGap)),
        new("Mirror", "mirror", "max_gap", "Maximum gap (s)", SettingKind.Double,
            "Max delay per mirror connection in seconds (>= min_gap)", c => F(c.Mirror.MaxGap)),
        new("Mirror", "mirror", "attachments", "Download attachments", SettingKind.Bool,
            "Download post attachment files into the mirror (true/false)", c => B(c.Mirror.Attachments)),
        new("Mirror", "mirror", "dir", "Mirror folder", SettingKind.Path,
            "Custom mirror directory (empty = <data_dir>\\mirror)", c => c.Mirror.Dir),
        new("Mirror", "mirror", "extra_paths", "Extra forum paths", SettingKind.StringList,
            "Comma-separated extra paths on the forum to mirror (e.g. /logo.png)", c => string.Join(", ", c.Mirror.ExtraPaths)),
        new("Mirror", "mirror", "extra_urls", "Extra asset URLs", SettingKind.StringList,
            "Comma-separated external static asset URLs to mirror", c => string.Join(", ", c.Mirror.ExtraUrls)),

        // Pacing & HTTP
        new("Pacing & HTTP", "pacing", "min_delay", "Minimum page delay (s)", SettingKind.Double,
            $"Min pause between crawl requests in seconds (hard floor {HardLimits.MinDelayFloor} s)", c => F(c.Pacing.MinDelay)),
        new("Pacing & HTTP", "pacing", "max_delay", "Maximum page delay (s)", SettingKind.Double,
            "Max pause between crawl requests in seconds (>= min_delay)", c => F(c.Pacing.MaxDelay)),
        new("Pacing & HTTP", "pacing", "slow_ratio", "Slowdown ratio", SettingKind.Double,
            "Slow down when recent server times exceed median * ratio (> 1)", c => F(c.Pacing.SlowRatio)),
        new("Pacing & HTTP", "pacing", "slow_step", "Slowdown step", SettingKind.Double,
            "Multiplier applied on each slowdown step (> 1)", c => F(c.Pacing.SlowStep)),
        new("Pacing & HTTP", "pacing", "slow_max", "Max slowdown multiplier", SettingKind.Double,
            "Upper cap on the automatic pacing slowdown multiplier (>= 1)", c => F(c.Pacing.SlowMax)),
        new("Pacing & HTTP", "pacing", "relax_after", "Relax after (pages)", SettingKind.Int,
            "Normal responses in a row before easing slowdown back down (>= 1)", c => I(c.Pacing.RelaxAfter)),
        new("Pacing & HTTP", "http", "connect_timeout", "Connect timeout (s)", SettingKind.Double,
            "TCP/TLS connection timeout in seconds (0..120)", c => F(c.Http.ConnectTimeout)),
        new("Pacing & HTTP", "http", "read_timeout", "Read timeout (s)", SettingKind.Double,
            "Idle read timeout per request/chunk in seconds (0..600)", c => F(c.Http.ReadTimeout)),
        new("Pacing & HTTP", "http", "read_robots_txt", "Read robots.txt", SettingKind.Bool,
            "Fetch and obey robots.txt before runs (true/false)", c => B(c.Http.ReadRobotsTxt)),
        new("Pacing & HTTP", "http", "user_agent", "User-Agent header", SettingKind.String,
            "HTTP User-Agent string sent with requests", c => c.Http.UserAgent),

        // Forum
        new("Forum", "forum", "base_url", "Forum index.php URL", SettingKind.String,
            "HTTPS URL ending in /index.php (no query string or custom port)", c => c.Forum.BaseUrl),
        new("Forum", "forum", "display_name", "Display name", SettingKind.String,
            "Your forum display name (used to confirm logged-in board index)", c => c.Forum.DisplayName),
        new("Forum", "forum", "member_id", "Member ID", SettingKind.Long,
            "Your numeric SMF member ID (positive integer)", c => I(c.Forum.MemberId)),
        new("Forum", "forum", "posts_per_page", "Posts per page", SettingKind.Int,
            $"SMF posts per topic page (5..{HardLimits.MaxPerPage}; must match forum profile)", c => I(c.Forum.PostsPerPage)),
        new("Forum", "forum", "topics_per_page", "Topics per page", SettingKind.Int,
            $"SMF topics per board page (5..{HardLimits.MaxPerPage}; must match forum profile)", c => I(c.Forum.TopicsPerPage)),
        new("Forum", "forum", "members_per_page", "Members per page", SettingKind.Int,
            $"SMF members per memberlist page (5..{HardLimits.MaxPerPage})", c => I(c.Forum.MembersPerPage)),
        new("Forum", "forum", "time_zone", "Forum time zone", SettingKind.String,
            "IANA time zone configured in your SMF profile (e.g. UTC)", c => c.Forum.TimeZone),
        new("Forum", "forum", "time_format", "Forum time format", SettingKind.String,
            "SMF strftime format string (e.g. %d %B %Y, %H:%M:%S)", c => c.Forum.TimeFormat),
        new("Forum", "forum", "redirect_boards", "Redirect board IDs", SettingKind.LongList,
            "Comma-separated redirect board IDs to never request (e.g. 47, 48)", c => string.Join(", ", c.Forum.RedirectBoards)),

        // Sync & Backups
        new("Sync & Backups", "sync", "use_feed", "Check recent-posts feed", SettingKind.Bool,
            "Fetch SMF recent-posts XML feed at the start of sync", c => B(c.Sync.UseFeed)),
        new("Sync & Backups", "sync", "backup_after", "Auto-backup after sync", SettingKind.Bool,
            "Create a verified VACUUM INTO backup after each completed sync", c => B(c.Sync.BackupAfter)),
        new("Sync & Backups", "sync", "keep_weekly", "Weekly backups kept", SettingKind.Int,
            "Number of newest backups kept when pruning", c => I(c.Sync.KeepWeekly)),
        new("Sync & Backups", "sync", "keep_monthly", "Monthly backups kept", SettingKind.Int,
            "Number of monthly backups kept when pruning", c => I(c.Sync.KeepMonthly)),
        new("Sync & Backups", "sync", "full_walk_weeks", "Full walk interval (wks)", SettingKind.Int,
            "Walk every board's listings in full every N weeks (>= 1)", c => I(c.Sync.FullWalkWeeks)),
        new("Sync & Backups", "sync", "reverify_weeks", "Topic re-verify cycle (wks)", SettingKind.Int,
            "Re-check 1/N of all topic pages per weekly sync (>= 1)", c => I(c.Sync.ReverifyWeeks)),
        new("Sync & Backups", "sync", "profile_reverify_weeks", "Profile re-verify cycle (wks)", SettingKind.Int,
            "Re-check 1/N of member profiles per weekly sync (>= 1)", c => I(c.Sync.ProfileReverifyWeeks)),
        new("Sync & Backups", "sync", "recent_days", "Recent activity window (days)", SettingKind.Int,
            "Re-verify pages with posts newer than N days", c => I(c.Sync.RecentDays)),
        new("Sync & Backups", "sync", "max_reverify_pages", "Max re-verify pages/sync", SettingKind.Int,
            "Cap on rolling re-verification pages per sync", c => I(c.Sync.MaxReverifyPages)),
        new("Sync & Backups", "sync", "max_missing_posts", "Circuit breaker: posts", SettingKind.Int,
            "Hold run if it would newly mark more than N posts missing", c => I(c.Sync.MaxMissingPosts)),
        new("Sync & Backups", "sync", "max_missing_topics", "Circuit breaker: topics", SettingKind.Int,
            "Hold run if it would newly mark more than N topics missing", c => I(c.Sync.MaxMissingTopics)),
        new("Sync & Backups", "sync", "mass_change_ratio", "Mass-change stop ratio", SettingKind.Double,
            "Stop sync if more than this fraction of seen posts changed (0..1)", c => F(c.Sync.MassChangeRatio)),
        new("Sync & Backups", "sync", "stale_days", "Stale sync warning (days)", SettingKind.Int,
            "Logon check warns when no sync succeeded for N days", c => I(c.Sync.StaleDays)),
        new("Sync & Backups", "sync", "time_limit_hours", "Scheduled task limit (h)", SettingKind.Double,
            "Max hours a scheduled sync task may run (0..72)", c => F(c.Sync.TimeLimitHours)),

        // Backoff & Limits
        new("Backoff & Limits", "backoff", "base_delay", "Backoff base delay (s)", SettingKind.Double,
            "Initial retry backoff in seconds (>= 1)", c => F(c.Backoff.BaseDelay)),
        new("Backoff & Limits", "backoff", "max_delay", "Backoff max delay (s)", SettingKind.Double,
            $"Cap on exponential backoff in seconds (base_delay..{HardLimits.MaxBackoffSeconds})", c => F(c.Backoff.MaxDelay)),
        new("Backoff & Limits", "backoff", "max_consecutive_failures", "Max failures in a row", SettingKind.Int,
            "Stop run after N consecutive transient errors (1..10)", c => I(c.Backoff.MaxConsecutiveFailures)),
        new("Backoff & Limits", "backoff", "attempts_per_page", "Retries per page", SettingKind.Int,
            "Immediate retry attempts before setting a page aside (1..10)", c => I(c.Backoff.AttemptsPerPage)),
        new("Backoff & Limits", "backoff", "page_retry_after", "Set-aside retry wait (s)", SettingKind.Double,
            "Seconds before retrying a set-aside page (>= 60)", c => F(c.Backoff.PageRetryAfter)),
        new("Backoff & Limits", "backoff", "wait_on_maintenance", "Wait during maintenance", SettingKind.Bool,
            "Wait and retry when forum reports maintenance instead of stopping", c => B(c.Backoff.WaitOnMaintenance)),
        new("Backoff & Limits", "limits", "request_budget", "Request budget per run", SettingKind.Long,
            "Max HTTP requests per run (0 = unlimited)", c => I(c.Limits.RequestBudget)),
        new("Backoff & Limits", "limits", "max_parse_failures", "Max parse failures", SettingKind.Int,
            "Stop run after more than N unexpected page structures (>= 1)", c => I(c.Limits.MaxParseFailures)),
        new("Backoff & Limits", "quiet_hours", "start", "Quiet hours start (HH:mm)", SettingKind.String,
            "Start of no-request window in HH:mm (empty disables quiet hours)", c => c.QuietHours.Start),
        new("Backoff & Limits", "quiet_hours", "end", "Quiet hours end (HH:mm)", SettingKind.String,
            "End of no-request window in HH:mm (empty disables quiet hours)", c => c.QuietHours.End),
        new("Backoff & Limits", "quiet_hours", "timezone", "Quiet hours time zone", SettingKind.String,
            "IANA time zone for quiet hours (e.g. Australia/Sydney or UTC)", c => c.QuietHours.Timezone),

        // Paths & Security
        new("Paths & Security", "paths", "data_dir", "Data folder", SettingKind.Path,
            "Absolute folder for raw.sqlite, archive.sqlite, logs and exports", c => c.Paths.DataDir),
        new("Paths & Security", "paths", "backup_dir", "Backup folder", SettingKind.Path,
            "Absolute folder for VACUUM INTO backups", c => c.Paths.BackupDir),
        new("Paths & Security", "paths", "cookie_file", "Cookie file override", SettingKind.Path,
            "Custom absolute cookie file path (empty = default user app-data)", c => c.Paths.CookieFile),
        new("Paths & Security", "paths", "foreign_locks", "Foreign run-lock files", SettingKind.StringList,
            "Comma-separated absolute lock files to respect (empty = none)", c => string.Join(", ", c.Paths.ForeignLocks)),
        new("Paths & Security", "credentials", "store", "Credential store", SettingKind.Enum,
            "Where login credentials live (auto, windows, secret-service, file)", c => c.Credentials.Store, SecretStores.Kinds),
        new("Paths & Security", "credentials", "file", "Credential file path", SettingKind.Path,
            "Path for store = \"file\" (empty = default user app-data)", c => c.Credentials.File),
        new("Paths & Security", "collections", "default", "Default collection label", SettingKind.String,
            "Default collection tag written into boards/topics/posts", c => c.Collections.Default),
        new("Paths & Security", "safety", "standing_permission", "Standing permission", SettingKind.Bool,
            "Allow non-interactive networked runs with PAPERWASP_OWNER_APPROVED=yes", c => B(c.Safety.StandingPermission)),
    ];

    public static SettingDef? Find(string fullKey) =>
        All.FirstOrDefault(s => s.FullKey.Equals(fullKey, StringComparison.OrdinalIgnoreCase));

    /// <summary>Converts user input for a setting into a validated TOML literal string.</summary>
    public static string ToTomlLiteral(SettingDef def, string input)
    {
        var t = input.Trim();
        switch (def.Kind)
        {
            case SettingKind.Bool:
                return t.ToLowerInvariant() switch
                {
                    "true" or "yes" or "y" or "on" or "1" => "true",
                    "false" or "no" or "n" or "off" or "0" => "false",
                    _ => throw new ConfigError($"{def.FullKey}: enter true or false"),
                };
            case SettingKind.Int:
                if (!int.TryParse(t, NumberStyles.Integer, CultureInfo.InvariantCulture, out var iv))
                    throw new ConfigError($"{def.FullKey}: expected a whole number");
                return iv.ToString(CultureInfo.InvariantCulture);
            case SettingKind.Long:
                if (!long.TryParse(t, NumberStyles.Integer, CultureInfo.InvariantCulture, out var lv))
                    throw new ConfigError($"{def.FullKey}: expected a whole number");
                return lv.ToString(CultureInfo.InvariantCulture);
            case SettingKind.Double:
                if (!double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out var dv) || double.IsNaN(dv) || double.IsInfinity(dv))
                    throw new ConfigError($"{def.FullKey}: expected a number");
                var s = dv.ToString("0.0###", CultureInfo.InvariantCulture);
                return s;
            case SettingKind.Enum:
                var match = def.Choices!.FirstOrDefault(c => c.Equals(t, StringComparison.OrdinalIgnoreCase))
                    ?? throw new ConfigError($"{def.FullKey}: must be one of {string.Join(", ", def.Choices!)}");
                return ConfigFile.TomlString(match);
            case SettingKind.Path:
                var p = t.Trim('"');
                if (p.Length > 0 && !Path.IsPathFullyQualified(p))
                    throw new ConfigError($"{def.FullKey}: must be an absolute path (or empty)");
                if (p.Length > 0) p = Path.TrimEndingDirectorySeparator(Path.GetFullPath(p));
                return ConfigFile.TomlString(p);
            case SettingKind.String:
                return ConfigFile.TomlString(t);
            case SettingKind.StringList:
                if (t.Length == 0) return "[]";
                var items = t.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return "[" + string.Join(", ", items.Select(x => ConfigFile.TomlString(x.Trim('"')))) + "]";
            case SettingKind.LongList:
                if (t.Length == 0) return "[]";
                var nums = new List<string>();
                foreach (var part in t.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (!long.TryParse(part, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n))
                        throw new ConfigError($"{def.FullKey}: '{part}' is not a whole number");
                    nums.Add(n.ToString(CultureInfo.InvariantCulture));
                }
                return "[" + string.Join(", ", nums) + "]";
            default:
                throw new ConfigError($"unsupported setting kind {def.Kind}");
        }
    }

    public static int Run(Args a, string configPath, TextWriter o, TextWriter err)
    {
        if (!File.Exists(configPath)) { err.WriteLine($"config file not found: {configPath}"); return 2; }
        var sub = a.Words.ElementAtOrDefault(1);
        switch (sub)
        {
            case "show":
                return Show(configPath, a.Words.ElementAtOrDefault(2), o, err);
            case "set":
                var key = a.Words.ElementAtOrDefault(2);
                if (key is null) { err.WriteLine("usage: paperwasp settings set <section.key> <value>"); return 2; }
                var val = a.Words.Count >= 4 ? string.Join(' ', a.Words.Skip(3)) : "";
                return SetCli(configPath, key, val, o, err);
            case null:
                if (Console.IsInputRedirected || Console.IsOutputRedirected)
                    return Show(configPath, null, o, err);
                return RunInteractive(configPath, o);
            default:
                // allow `paperwasp settings mirror` as shorthand for `settings show mirror`
                return Show(configPath, sub, o, err);
        }
    }

    public static int Show(string configPath, string? filter, TextWriter o, TextWriter err)
    {
        AppConfig cfg;
        try { cfg = AppConfig.Load(configPath); }
        catch (ConfigError e) { err.WriteLine(e.Message); return 2; }
        o.WriteLine($"Config: {Path.GetFullPath(configPath)}");
        var matched = 0;
        foreach (var group in Groups)
        {
            var items = All.Where(s => s.Group == group && (filter is null
                || s.Group.Contains(filter, StringComparison.OrdinalIgnoreCase)
                || s.Section.Contains(filter, StringComparison.OrdinalIgnoreCase)
                || s.FullKey.Contains(filter, StringComparison.OrdinalIgnoreCase))).ToList();
            if (items.Count == 0) continue;
            matched += items.Count;
            o.WriteLine();
            o.WriteLine($"[{group}]");
            foreach (var it in items)
            {
                var v = it.Read(cfg);
                o.WriteLine($"  {it.FullKey,-32} {(v.Length == 0 ? "(empty)" : v)}");
            }
        }
        if (matched == 0)
        {
            err.WriteLine($"No settings match '{filter}'. Groups: {string.Join(", ", Groups)}");
            return 1;
        }
        return 0;
    }

    public static int SetCli(string configPath, string fullKey, string value, TextWriter o, TextWriter err)
    {
        var def = Find(fullKey);
        if (def is null)
        {
            err.WriteLine($"Unknown setting '{fullKey}'. Run `paperwasp settings show` to list all settings.");
            return 2;
        }
        try
        {
            var raw = ToTomlLiteral(def, value);
            var cfg = ConfigFile.SaveRaw(configPath, def.Section, def.Key, raw);
            var saved = def.Read(cfg);
            o.WriteLine($"  ok   {def.FullKey} = {(saved.Length == 0 ? "(empty)" : saved)}");
            return 0;
        }
        catch (Exception e) when (e is ConfigError or IOException or UnauthorizedAccessException)
        {
            err.WriteLine("Not saved: " + e.Message);
            return 1;
        }
    }

    private const int FrameMs = 125;

    private static readonly string[] ShortGroups =
    [
        "Mirror",
        "Pacing",
        "Forum",
        "Sync",
        "Limits",
        "Paths",
    ];

    private static int RunInteractive(string configPath, TextWriter o)
    {
        AppConfig cfg;
        try { cfg = AppConfig.Load(configPath); }
        catch (ConfigError e) { ColorConsole.Fail(e.Message); return 2; }

        while (Console.KeyAvailable) Console.ReadKey(intercept: true);
        using var screen = new ConsoleScreen();
        var psy = LiveModel.Psychedelic && ColorConsole.Enabled && screen.Ansi;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var savedCtrlC = Console.TreatControlCAsInput;
        Console.TreatControlCAsInput = true;
        Console.CursorVisible = false;
        screen.Reset();
        var groupIdx = 0;
        var itemIdx = 0;
        string? notice = null;
        var noticeOk = true;
        var lastDraw = long.MinValue;
        var dirty = true;
        try
        {
            while (true)
            {
                var items = All.Where(s => s.Group == Groups[groupIdx]).ToList();
                itemIdx = Math.Clamp(itemIdx, 0, items.Count - 1);

                if (screen.SizeChanged) { screen.Reset(); dirty = true; }
                var frame = psy ? clock.ElapsedMilliseconds / FrameMs : clock.ElapsedMilliseconds / 1000;
                if (dirty || frame != lastDraw)
                {
                    lastDraw = frame;
                    dirty = false;
                    RenderBuffer(screen, configPath, cfg, groupIdx, items, itemIdx, notice, noticeOk, DateTime.Now, psy, clock.Elapsed.TotalSeconds);
                    screen.Flush();
                }

                if (!Console.KeyAvailable)
                {
                    Thread.Sleep(20);
                    continue;
                }

                var k = Console.ReadKey(intercept: true);
                dirty = true;
                notice = null;
                if (k.Key == ConsoleKey.Escape || (k.Key == ConsoleKey.C && k.Modifiers.HasFlag(ConsoleModifiers.Control)) || k.Key == ConsoleKey.Q)
                    return 0;
                switch (k.Key)
                {
                    case ConsoleKey.UpArrow:
                        itemIdx = (itemIdx - 1 + items.Count) % items.Count;
                        continue;
                    case ConsoleKey.DownArrow:
                        itemIdx = (itemIdx + 1) % items.Count;
                        continue;
                    case ConsoleKey.Home:
                        itemIdx = 0;
                        continue;
                    case ConsoleKey.End:
                        itemIdx = items.Count - 1;
                        continue;
                    case ConsoleKey.LeftArrow:
                        groupIdx = (groupIdx - 1 + Groups.Length) % Groups.Length;
                        itemIdx = 0;
                        continue;
                    case ConsoleKey.RightArrow or ConsoleKey.Tab:
                        groupIdx = (groupIdx + 1) % Groups.Length;
                        itemIdx = 0;
                        continue;
                }
                if (k.KeyChar is >= '1' and <= '6')
                {
                    var g = k.KeyChar - '1';
                    if (g < Groups.Length) { groupIdx = g; itemIdx = 0; }
                    continue;
                }
                if (k.Key is not (ConsoleKey.Enter or ConsoleKey.Spacebar)) continue;

                var def = items[itemIdx];
                try
                {
                    if (def.Kind == SettingKind.Bool)
                    {
                        var next = def.Read(cfg) == "true" ? "false" : "true";
                        cfg = ConfigFile.SaveRaw(configPath, def.Section, def.Key, next);
                        notice = $"{def.FullKey} = {next}";
                        noticeOk = true;
                    }
                    else if (def.Kind == SettingKind.Enum && def.Choices is { Length: > 0 } choices)
                    {
                        var cur = def.Read(cfg);
                        var idx = Array.FindIndex(choices, c => c.Equals(cur, StringComparison.OrdinalIgnoreCase));
                        var next = choices[(idx + 1) % choices.Length];
                        cfg = ConfigFile.SaveRaw(configPath, def.Section, def.Key, ConfigFile.TomlString(next));
                        notice = $"{def.FullKey} = {next}";
                        noticeOk = true;
                    }
                    else
                    {
                        Console.ResetColor();
                        Console.Clear();
                        Console.CursorVisible = true;
                        ColorConsole.Header($"settings · {def.FullKey}");
                        (cfg, notice, noticeOk) = EditPrompt(configPath, cfg, def, o);
                        Console.CursorVisible = false;
                        screen.Reset();
                    }
                }
                catch (Exception e) when (e is ConfigError or IOException or UnauthorizedAccessException)
                {
                    notice = e.Message.Replace("\r", "", StringComparison.Ordinal).Replace("\n", " · ", StringComparison.Ordinal);
                    noticeOk = false;
                    Console.CursorVisible = false;
                    screen.Reset();
                }
            }
        }
        finally
        {
            Console.TreatControlCAsInput = savedCtrlC;
            Console.ResetColor();
            Console.Clear();
            Console.CursorVisible = true;
        }
    }

    private static (AppConfig Cfg, string? Notice, bool Ok) EditPrompt(string configPath, AppConfig cfg, SettingDef def, TextWriter o)
    {
        Console.CursorVisible = true;
        Console.WriteLine();
        var cur = def.Read(cfg);
        var clearNote = def.Kind is SettingKind.String or SettingKind.Path or SettingKind.StringList or SettingKind.LongList
            ? " (type '-' to clear, Esc to cancel)"
            : " (Esc to cancel)";
        o.WriteLine($"  {def.Label} [{def.FullKey}] — {def.Hint}");
        var prompt = $"  New value [{(cur.Length == 0 ? "empty" : cur)}]{clearNote}: ";
        var typed = Commands.ReadPrompt(o, prompt, mask: false, () => Console.ReadKey(intercept: true));
        if (typed is null) return (cfg, "Cancelled", true);
        if (typed.Trim().Length == 0) return (cfg, "Unchanged", true);
        var val = typed.Trim() == "-" ? "" : typed.Trim();

        // Special handling for quiet_hours start/end pair (both must be set or both empty).
        if (def.Section == "quiet_hours" && def.Key is "start" or "end")
        {
            var otherKey = def.Key == "start" ? "end" : "start";
            var otherCur = otherKey == "start" ? cfg.QuietHours.Start : cfg.QuietHours.End;
            if (val.Length == 0)
            {
                var text = ConfigFile.SetString(ConfigFile.SetString(File.ReadAllText(configPath), "quiet_hours", "start", ""), "quiet_hours", "end", "");
                var next = AppConfig.Parse(text);
                var tmp = configPath + ".tmp";
                File.WriteAllText(tmp, text, new UTF8Encoding(false));
                File.Move(tmp, configPath, overwrite: true);
                return (next, "Quiet hours disabled (start and end cleared)", true);
            }
            if (otherCur.Length == 0)
            {
                var otherTyped = Commands.ReadPrompt(o, $"  Also enter quiet_hours.{otherKey} (HH:mm): ", mask: false, () => Console.ReadKey(intercept: true));
                if (otherTyped is null || otherTyped.Trim().Length == 0) return (cfg, "Cancelled (both start and end are required)", false);
                var text = ConfigFile.SetString(ConfigFile.SetString(File.ReadAllText(configPath), "quiet_hours", def.Key, val), "quiet_hours", otherKey, otherTyped.Trim());
                var next = AppConfig.Parse(text);
                var tmp = configPath + ".tmp";
                File.WriteAllText(tmp, text, new UTF8Encoding(false));
                File.Move(tmp, configPath, overwrite: true);
                return (next, $"Quiet hours set to {next.QuietHours.Start}–{next.QuietHours.End}", true);
            }
        }

        var raw = ToTomlLiteral(def, val);
        var updated = ConfigFile.SaveRaw(configPath, def.Section, def.Key, raw);
        var shown = def.Read(updated);
        return (updated, $"{def.FullKey} = {(shown.Length == 0 ? "(empty)" : shown)}", true);
    }

    /// <summary>Draws the interactive Settings window onto a double-buffered screen with flying bees on the desktop.</summary>
    public static void RenderBuffer(BufferScreen s, string configPath, AppConfig cfg, int groupIdx,
        IReadOnlyList<SettingDef> items, int selected, string? notice, bool noticeOk, DateTime localNow, bool psy, double t)
    {
        int w = s.Width, h = s.Height;
        const ConsoleColor desk = ConsoleColor.DarkBlue;
        const ConsoleColor winBg = ConsoleColor.Gray;
        const ConsoleColor winFg = ConsoleColor.Black;
        const ConsoleColor barBg = ConsoleColor.Gray;

        if (w < MenuView.MinWidth || h < MenuView.MinHeight)
        {
            s.Fill(0, 0, w, h, ' ', ConsoleColor.Gray, ConsoleColor.Black);
            s.Put(0, 0, $"Make the window at least {MenuView.MinWidth}×{MenuView.MinHeight} (now {w}×{h}). Esc goes back.", ConsoleColor.Yellow, ConsoleColor.Black);
            return;
        }

        var ink = new Rgb(232, 222, 255);
        var night = new Rgb(16, 8, 30);
        var dim = new Rgb(115, 102, 145);
        var white = new Rgb(255, 255, 255);
        var gold = new Rgb(255, 232, 110);
        var pink = new Rgb(255, 110, 200);
        var good = new Rgb(110, 255, 140);
        var bad = new Rgb(255, 80, 80);
        var cyan = new Rgb(150, 235, 255);

        var winW = Math.Clamp(w - 16, 70, 94);
        var maxWinH = h >= 28 ? h - 6 : Math.Max(14, h - 4);
        var winH = Math.Min(maxWinH, Math.Max(items.Count, 12) + 7);
        var wx = (w - winW) / 2;
        var wy = Math.Max(h >= 28 ? 4 : 2, (h - winH) / 2);

        // desktop + plasma + flying bees behind the Settings window
        s.Fill(0, 1, w, h - 2, '░', ConsoleColor.Blue, desk);
        if (psy) MenuView.Plasma(s, 1, h - 2, t);
        BeeSwarm.DrawDesktop(s, 1, h - 2, t, psy, winW);

        // top bar
        Rgb? barRgb = psy ? new Rgb(34, 10, 58) : null;
        s.Fill(0, 0, w, 1, ' ', winFg, barBg, psy ? ink : null, barRgb);
        s.Put(1, 0, "≡", ConsoleColor.Red, barBg, psy ? pink : null, barRgb);
        const string brand = "Paperwasp Settings";
        for (var i = 0; i < brand.Length; i++)
            s.Put(3 + i, 0, brand[i].ToString(), winFg, barBg, psy ? Rgb.Hsv(i / 18.0 - t * 0.25, 0.65, 1) : null, barRgb);
        var clock = localNow.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        var pathRoom = w - 26 - clock.Length;
        if (pathRoom > 12)
        {
            var fullPath = Path.GetFullPath(configPath);
            var shownPath = fullPath.Length > pathRoom ? "…" + fullPath[^(pathRoom - 1)..] : fullPath;
            s.Put(23, 0, shownPath, ConsoleColor.DarkGray, barBg, psy ? dim : null, barRgb);
        }
        s.Put(w - clock.Length - 1, 0, clock, winFg, barBg, psy ? Rgb.Hsv(t * 0.08, 0.35, 1) : null, barRgb);

        // main Settings window with running-light border
        var title = $"Settings: {Groups[groupIdx]}";
        Rgb? bg = psy ? night : null;
        s.Window(wx, wy, winW, winH, title, winFg, winBg, shadow: true, psy ? ink : null, bg);
        if (psy)
        {
            var cells = BufferScreen.Perimeter(wx, wy, winW, winH).ToList();
            for (var k = 0; k < cells.Count; k++)
            {
                var hue = k / (double)cells.Count * 2 + t * 0.30;
                s.Tint(cells[k].X, cells[k].Y, Rgb.Hsv(hue, 0.85, 1), null);
            }
            var framed = $"╡ {title} ╞";
            var tx = wx + (winW - framed.Length) / 2;
            for (var i = 2; i < framed.Length - 2; i++)
                s.Tint(tx + i, wy, white, Rgb.Hsv(t * 0.1 + 0.15, 0.8, 0.5));
        }

        var innerW = winW - 4;
        var innerX = wx + 2;

        // category tabs row (compact labels on narrower screens so all 6 fit cleanly)
        var tabRow = wy + 1;
        var useFull = innerW >= 96;
        var txPos = innerX;
        for (var i = 0; i < Groups.Length; i++)
        {
            var label = useFull ? Groups[i] : ShortGroups[i];
            var tab = $" {i + 1} {label} ";
            if (txPos + tab.Length > wx + winW - 2) break;
            var active = i == groupIdx;
            if (active)
            {
                s.Put(txPos, tabRow, tab, ConsoleColor.White, ConsoleColor.DarkCyan, psy ? gold : null, psy ? new Rgb(88, 30, 140) : null);
                s.Put(txPos + 1, tabRow, (i + 1).ToString(CultureInfo.InvariantCulture), ConsoleColor.Yellow, ConsoleColor.DarkCyan, psy ? white : null, psy ? new Rgb(88, 30, 140) : null);
            }
            else
            {
                s.Put(txPos, tabRow, tab, winFg, winBg, psy ? dim : null, bg);
                s.Put(txPos + 1, tabRow, (i + 1).ToString(CultureInfo.InvariantCulture), ConsoleColor.Red, winBg, psy ? pink : null, bg);
            }
            txPos += tab.Length + 1;
        }

        // divider below tabs
        var divColor = psy ? new Rgb(95, 75, 138) : (Rgb?)null;
        s.Put(wx + 1, wy + 2, new string('─', winW - 2), ConsoleColor.DarkGray, winBg, divColor, bg);

        // scrollable list of settings
        var visibleRows = Math.Max(1, winH - 7);
        var scroll = Math.Clamp(selected - visibleRows / 2, 0, Math.Max(0, items.Count - visibleRows));
        var labelW = Math.Min(32, Math.Max(22, innerW / 2 - 4));
        for (var rowIdx = 0; rowIdx < visibleRows; rowIdx++)
        {
            var idx = scroll + rowIdx;
            if (idx >= items.Count) break;
            var y = wy + 3 + rowIdx;
            var it = items[idx];
            var cur = it.Read(cfg);
            var tag = it.Kind == SettingKind.Bool ? "[toggle]" : it.Kind == SettingKind.Enum ? "[cycle]" : "";
            var valW = Math.Max(12, innerW - labelW - 6 - (idx == selected && tag.Length > 0 ? tag.Length + 1 : 0));
            var shown = cur.Length == 0 ? "(empty)" : cur.Length > valW ? cur[..(valW - 1)] + "…" : cur;
            var name = it.Label.Length > labelW ? it.Label[..(labelW - 1)] + "…" : it.Label.PadRight(labelW);
            var lit = idx == selected;
            var prefix = lit ? " ► " : "   ";

            if (lit)
            {
                var body = (prefix + name + " " + shown).PadRight(Math.Max(prefix.Length + name.Length + shown.Length + 2, innerW - tag.Length)) + tag;
                if (body.Length > innerW) body = body[..innerW];
                s.Put(innerX, y, body.PadRight(innerW), ConsoleColor.White, ConsoleColor.DarkCyan);
                if (psy)
                {
                    for (var j = 0; j < innerW; j++)
                        s.Tint(innerX + j, y, j < 3 ? gold : white, Rgb.Hsv(t * 0.14 + j / (double)innerW * 0.45, 0.72, 0.52));
                }
            }
            else
            {
                s.Put(innerX, y, prefix + name + " ", winFg, winBg, psy ? ink : null, bg);
                var valCalm = it.Kind == SettingKind.Bool
                    ? (cur == "true" ? ConsoleColor.DarkGreen : ConsoleColor.DarkGray)
                    : (cur.Length == 0 ? ConsoleColor.DarkGray : ConsoleColor.DarkBlue);
                Rgb? valRgb = psy
                    ? (it.Kind == SettingKind.Bool ? (cur == "true" ? good : dim) : (cur.Length == 0 ? dim : cyan))
                    : null;
                s.Put(innerX + prefix.Length + name.Length + 1, y, shown, valCalm, winBg, valRgb, bg);
            }
        }

        // footer divider, hint and notice inside the window
        var footDiv = wy + winH - 4;
        s.Put(wx + 1, footDiv, new string('─', winW - 2), ConsoleColor.DarkGray, winBg, divColor, bg);

        var sel = items[selected];
        var keyText = sel.FullKey + "  ";
        var hintRoom = Math.Max(0, innerW - keyText.Length);
        var hintText = sel.Hint.Length > hintRoom ? (hintRoom > 1 ? sel.Hint[..(hintRoom - 1)] + "…" : "") : sel.Hint;
        s.Put(innerX, footDiv + 1, keyText, ConsoleColor.DarkYellow, winBg, psy ? gold : null, bg);
        s.Put(innerX + keyText.Length, footDiv + 1, hintText, winFg, winBg, psy ? ink : null, bg);

        if (notice is not null)
        {
            var mark = noticeOk ? "√ " : "× ";
            var msg = mark + notice;
            if (msg.Length > innerW) msg = msg[..(innerW - 1)] + "…";
            s.Put(innerX, footDiv + 2, msg, noticeOk ? ConsoleColor.DarkGreen : ConsoleColor.DarkRed, winBg, psy ? (noticeOk ? good : bad) : null, bg);
        }
        else if (items.Count > visibleRows)
        {
            var pos = $"showing {scroll + 1}–{Math.Min(items.Count, scroll + visibleRows)} of {items.Count}";
            s.Put(innerX, footDiv + 2, pos, ConsoleColor.DarkGray, winBg, psy ? dim : null, bg);
        }

        // bottom status bar
        var sy = h - 1;
        s.Fill(0, sy, w, 1, ' ', winFg, ConsoleColor.DarkCyan);
        var keys = new[] { ("↑↓", "Move"), ("←→/1-6", "Category"), ("Enter", "Edit/Toggle"), ("Esc", "Back") };
        var sx = 1;
        foreach (var (k, lbl) in keys)
        {
            s.Put(sx, sy, k, ConsoleColor.Yellow, ConsoleColor.DarkCyan); sx += k.Length + 1;
            s.Put(sx, sy, lbl, ConsoleColor.White, ConsoleColor.DarkCyan); sx += lbl.Length + 2;
        }
        if (psy)
        {
            for (var i = 0; i < w; i++)
            {
                var isKey = s.FgAt(i, sy) == ConsoleColor.Yellow;
                s.Tint(i, sy, isKey ? gold : white, Rgb.Hsv(i / (double)w * 0.9 + t * 0.05, 0.7, 0.32));
            }
        }
    }
}
