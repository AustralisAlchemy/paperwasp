using System.Globalization;
using Tomlyn;
using Tomlyn.Model;

namespace Paperwasp.Config;

/// <summary>Limits enforced in code that no config file can loosen (brief §3.2, §8.17).</summary>
public static class HardLimits
{
    public const double MinDelayFloor = 2.0;
    public const int MaxRedirectHops = 3;
    public const long MaxResponseBytes = 25L * 1024 * 1024;
    public const double MaxBackoffSeconds = 3600.0;
    public const double MaxMaintenanceWaitSeconds = 7200.0;
    /// <summary>With wait_on_maintenance: waits for one request before the run stops anyway.</summary>
    public const int MaxMaintenanceWaits = 3;
    public const int MirrorMaxConnections = 4;
    public const double MirrorGapFloor = 0.5;
    public const int MaxPerPage = 50;
}

public sealed class ConfigError(string message) : Exception(message);

public sealed class ForumConfig
{
    public string BaseUrl { get; set; } = "";
    /// <summary>Optional fallback username; normally stored alongside the password via `paperwasp credentials set`.</summary>
    public string Username { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public long MemberId { get; set; }
    public int PostsPerPage { get; set; } = 50;
    public int TopicsPerPage { get; set; } = 50;
    public int MembersPerPage { get; set; } = 50;
    public string TimeZone { get; set; } = "UTC";
    public string TimeFormat { get; set; } = "%d %B %Y, %H:%M:%S";
    /// <summary>Known redirect boards: never requested (each request adds a click). Seeded; the board index adds more.</summary>
    public List<long> RedirectBoards { get; set; } = [];
}

public sealed class HttpConfig
{
    public string UserAgent { get; set; } =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
    public double ConnectTimeout { get; set; } = 20.0;
    public double ReadTimeout { get; set; } = 60.0;
    public bool ReadRobotsTxt { get; set; }
}

public sealed class PacingConfig
{
    public double MinDelay { get; set; } = 3.0;
    public double MaxDelay { get; set; } = 5.0;
    public double SlowRatio { get; set; } = 2.0;
    public double SlowStep { get; set; } = 1.5;
    public double SlowMax { get; set; } = 4.0;
    public int RelaxAfter { get; set; } = 20;
}

public sealed class BackoffConfig
{
    public double BaseDelay { get; set; } = 60.0;
    public double MaxDelay { get; set; } = 3600.0;
    public int MaxConsecutiveFailures { get; set; } = 10;
    public int AttemptsPerPage { get; set; } = 3;
    public double PageRetryAfter { get; set; } = 3600.0;
    public bool WaitOnMaintenance { get; set; }
}

public sealed class LimitsConfig
{
    public long RequestBudget { get; set; }
    public int MaxParseFailures { get; set; } = 3;
}

public sealed class QuietHoursConfig
{
    public string Start { get; set; } = "";
    public string End { get; set; } = "";
    public string Timezone { get; set; } = "UTC";
}

public sealed class PathsConfig
{
    public string DataDir { get; set; } = Path.Combine(AppConfig.UserDataDir, "data");
    public string BackupDir { get; set; } = Path.Combine(AppConfig.UserDataDir, "backups");
    public List<string> ForeignLocks { get; set; } = [];
    /// <summary>Empty = %LOCALAPPDATA%\paperwasp\cookies.dpapi.</summary>
    public string CookieFile { get; set; } = "";
}

/// <summary>Where the password lives: auto (Windows Credential Manager on Windows, the keyring elsewhere), windows,
/// secret-service (Linux keyring via secret-tool) or file (a JSON file readable only by you).</summary>
public sealed class CredentialsConfig
{
    public string Store { get; set; } = "auto";
    /// <summary>For store = "file". Empty = paperwasp\credentials.json in the user's local app-data folder (~/.local/share on Linux).</summary>
    public string File { get; set; } = "";
}

public sealed class SafetyConfig
{
    /// <summary>Owner's standing permission for PAPERWASP_OWNER_APPROVED (D5: not granted).</summary>
    public bool StandingPermission { get; set; }
}

public sealed class CollectionsConfig
{
    public string Default { get; set; } = "forum";
    public Dictionary<string, string> Categories { get; set; } = new();
    public Dictionary<string, string> Boards { get; set; } = new();
}

public sealed class MirrorConfig
{
    public string Dir { get; set; } = "";
    /// <summary>Build/update the offline mirror incrementally during crawl and sync, and fetch new assets after each run.</summary>
    public bool Live { get; set; }
    public int Connections { get; set; } = 2;
    public double MinGap { get; set; } = 1.0;
    public double MaxGap { get; set; } = 2.0;
    public bool Attachments { get; set; } = true;
    public string ExternalImages { get; set; } = "link";
    public List<string> ExtraPaths { get; set; } = [];
    public List<string> ExtraUrls { get; set; } = [];
}

public sealed class SyncConfig
{
    public bool UseFeed { get; set; } = true;
    public int ReverifyWeeks { get; set; } = 26;
    public int RecentDays { get; set; } = 28;
    public int MaxReverifyPages { get; set; } = 1500;
    public int ProfileReverifyWeeks { get; set; } = 26;
    public int FullWalkWeeks { get; set; } = 4;
    public int MaxMissingPosts { get; set; } = 50;
    public int MaxMissingTopics { get; set; } = 10;
    public double MassChangeRatio { get; set; } = 0.05;
    public int StaleDays { get; set; } = 14;
    public bool BackupAfter { get; set; } = true;
    public int KeepWeekly { get; set; } = 8;
    public int KeepMonthly { get; set; } = 6;
    public double TimeLimitHours { get; set; } = 12;
}

public sealed class AppConfig
{
    public ForumConfig Forum { get; set; } = new();
    public HttpConfig Http { get; set; } = new();
    public PacingConfig Pacing { get; set; } = new();
    public BackoffConfig Backoff { get; set; } = new();
    public LimitsConfig Limits { get; set; } = new();
    public QuietHoursConfig QuietHours { get; set; } = new();
    public PathsConfig Paths { get; set; } = new();
    public SafetyConfig Safety { get; set; } = new();
    public CredentialsConfig Credentials { get; set; } = new();
    public CollectionsConfig Collections { get; set; } = new();
    public MirrorConfig Mirror { get; set; } = new();
    public SyncConfig Sync { get; set; } = new();

    /// <summary>%LOCALAPPDATA%\paperwasp on Windows, ~/.local/share/paperwasp on Linux.</summary>
    public static string UserDataDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "paperwasp");

    public string CookieFilePath => Paths.CookieFile.Length > 0
        ? Paths.CookieFile
        : Path.Combine(UserDataDir, OperatingSystem.IsWindows() ? "cookies.dpapi" : "cookies.enc");

    public string CredentialFilePath => Credentials.File.Length > 0 ? Credentials.File : Path.Combine(UserDataDir, "credentials.json");

    public string CredentialTarget => $"paperwasp:{new Uri(Forum.BaseUrl).Host}";

    public static AppConfig Load(string path)
    {
        if (!File.Exists(path)) throw new ConfigError($"config file not found: {path}");
        return Parse(File.ReadAllText(path));
    }

    public static AppConfig Parse(string toml)
    {
        TomlTable root;
        try { root = TomlSerializer.Deserialize<TomlTable>(toml)!; }
        catch (TomlException e) { throw new ConfigError("config is not valid TOML: " + e.Message); }
        var c = new AppConfig();
        foreach (var (section, value) in root)
        {
            if (value is not TomlTable t) throw new ConfigError($"unexpected top-level key '{section}'");
            switch (section)
            {
                case "forum": Map(t, section, c.Forum); break;
                case "http": Map(t, section, c.Http); break;
                case "pacing": Map(t, section, c.Pacing); break;
                case "backoff": Map(t, section, c.Backoff); break;
                case "limits": Map(t, section, c.Limits); break;
                case "quiet_hours": Map(t, section, c.QuietHours); break;
                case "paths": Map(t, section, c.Paths); break;
                case "safety": Map(t, section, c.Safety); break;
                case "credentials": Map(t, section, c.Credentials); break;
                case "collections": Map(t, section, c.Collections); break;
                case "mirror": Map(t, section, c.Mirror); break;
                case "sync": Map(t, section, c.Sync); break;
                default: throw new ConfigError($"unknown config section [{section}]");
            }
        }
        c.Validate();
        return c;
    }

    private static string Snake(string pascal)
    {
        var sb = new System.Text.StringBuilder();
        for (var i = 0; i < pascal.Length; i++)
        {
            var ch = pascal[i];
            if (char.IsUpper(ch) && i > 0) sb.Append('_');
            sb.Append(char.ToLowerInvariant(ch));
        }
        return sb.ToString();
    }

    private static void Map(TomlTable table, string section, object target)
    {
        var props = target.GetType().GetProperties().ToDictionary(p => Snake(p.Name));
        foreach (var (key, value) in table)
        {
            if (!props.TryGetValue(key, out var prop)) throw new ConfigError($"unknown key '{key}' in [{section}]");
            try { prop.SetValue(target, Convert(value, prop.PropertyType)); }
            catch (Exception e) when (e is InvalidCastException or FormatException or OverflowException)
            {
                throw new ConfigError($"[{section}] {key}: expected {prop.PropertyType.Name}");
            }
        }
    }

    private static object Convert(object value, Type type)
    {
        if (type == typeof(string)) return value as string ?? throw new InvalidCastException();
        if (type == typeof(bool)) return value is bool b ? b : throw new InvalidCastException();
        if (type == typeof(int)) return value is long l ? checked((int)l) : throw new InvalidCastException();
        if (type == typeof(long)) return value is long l2 ? l2 : throw new InvalidCastException();
        if (type == typeof(double)) return value switch { double d => d, long l3 => (double)l3, _ => throw new InvalidCastException() };
        if (type == typeof(List<string>))
            return value is TomlArray a ? a.Select(x => x as string ?? throw new InvalidCastException()).ToList() : throw new InvalidCastException();
        if (type == typeof(List<long>))
            return value is TomlArray a2 ? a2.Select(x => x is long n ? n : throw new InvalidCastException()).ToList() : throw new InvalidCastException();
        if (type == typeof(Dictionary<string, string>))
            return value is TomlTable t
                ? t.ToDictionary(kv => kv.Key, kv => kv.Value as string ?? throw new InvalidCastException())
                : throw new InvalidCastException();
        throw new InvalidCastException();
    }

    /// <summary>Validates every section; the hard limits can't be loosened by config.</summary>
    public void Validate()
    {
        var errors = new List<string>();
        void Check(bool ok, string msg) { if (!ok) errors.Add(msg); }

        Check(Uri.TryCreate(Forum.BaseUrl, UriKind.Absolute, out var u) && u.Scheme == "https"
              && u.AbsolutePath.EndsWith("/index.php", StringComparison.Ordinal) && u.Query.Length == 0 && u.IsDefaultPort,
            "forum.base_url must be an https URL ending in /index.php, with no query or port");
        Check(Forum.MemberId > 0, "forum.member_id must be positive");
        foreach (var (name, v) in new[] { ("posts_per_page", Forum.PostsPerPage), ("topics_per_page", Forum.TopicsPerPage), ("members_per_page", Forum.MembersPerPage) })
            Check(v >= 5 && v <= HardLimits.MaxPerPage, $"forum.{name} must be 5..{HardLimits.MaxPerPage}");
        Check(TryZone(Forum.TimeZone), $"forum.time_zone '{Forum.TimeZone}' is not a known IANA zone");
        Check(Forum.TimeFormat.Contains('%'), "forum.time_format must be a strftime-style format");

        Check(SecretStores.Kinds.Contains(Credentials.Store), $"credentials.store must be one of {string.Join(", ", SecretStores.Kinds)}");
        Check(Http.UserAgent.Length > 0, "http.user_agent is required");
        Check(Http.ConnectTimeout is > 0 and <= 120, "http.connect_timeout must be 0..120 s");
        Check(Http.ReadTimeout is > 0 and <= 600, "http.read_timeout must be 0..600 s");

        Check(Pacing.MinDelay >= HardLimits.MinDelayFloor, $"pacing.min_delay must be at least {HardLimits.MinDelayFloor} s (hard floor in code)");
        Check(Pacing.MaxDelay >= Pacing.MinDelay, "pacing.max_delay must be >= min_delay");
        Check(Pacing.SlowRatio > 1, "pacing.slow_ratio must be > 1");
        Check(Pacing.SlowStep > 1, "pacing.slow_step must be > 1");
        Check(Pacing.SlowMax >= 1, "pacing.slow_max must be >= 1");
        Check(Pacing.RelaxAfter >= 1, "pacing.relax_after must be >= 1");

        Check(Backoff.BaseDelay >= 1, "backoff.base_delay must be >= 1 s");
        Check(Backoff.MaxDelay >= Backoff.BaseDelay && Backoff.MaxDelay <= HardLimits.MaxBackoffSeconds, "backoff.max_delay must be base_delay..3600");
        Check(Backoff.MaxConsecutiveFailures is >= 1 and <= 10, "backoff.max_consecutive_failures must be 1..10");
        Check(Backoff.AttemptsPerPage is >= 1 and <= 10, "backoff.attempts_per_page must be 1..10");
        Check(Backoff.PageRetryAfter >= 60, "backoff.page_retry_after must be >= 60 s");

        Check(Limits.RequestBudget >= 0, "limits.request_budget must be >= 0 (0 = unlimited)");
        Check(Limits.MaxParseFailures >= 1, "limits.max_parse_failures must be >= 1");

        var qhSet = QuietHours.Start.Length > 0 || QuietHours.End.Length > 0;
        if (qhSet)
        {
            Check(TimeOnly.TryParseExact(QuietHours.Start, "HH:mm", out _) && TimeOnly.TryParseExact(QuietHours.End, "HH:mm", out _),
                "quiet_hours.start and end must both be HH:mm (or both empty)");
            Check(TryZone(QuietHours.Timezone), $"quiet_hours.timezone '{QuietHours.Timezone}' is not a known IANA zone");
        }

        Check(Path.IsPathFullyQualified(Paths.DataDir), "paths.data_dir must be an absolute path");
        Check(Path.IsPathFullyQualified(Paths.BackupDir), "paths.backup_dir must be an absolute path");
        foreach (var f in Paths.ForeignLocks) Check(Path.IsPathFullyQualified(f), $"paths.foreign_locks entry '{f}' must be absolute");
        Check(Paths.CookieFile.Length == 0 || Path.IsPathFullyQualified(Paths.CookieFile), "paths.cookie_file must be absolute or empty");

        Check(Mirror.Connections >= 1 && Mirror.Connections <= HardLimits.MirrorMaxConnections, $"mirror.connections must be 1..{HardLimits.MirrorMaxConnections} (hard cap)");
        Check(Mirror.MinGap >= HardLimits.MirrorGapFloor, $"mirror.min_gap must be >= {HardLimits.MirrorGapFloor} s (hard floor)");
        Check(Mirror.MaxGap >= Mirror.MinGap, "mirror.max_gap must be >= min_gap");
        Check(Mirror.ExternalImages is "link", "mirror.external_images must be \"link\"");

        Check(Sync.ReverifyWeeks >= 1 && Sync.ProfileReverifyWeeks >= 1 && Sync.FullWalkWeeks >= 1, "sync week counts must be >= 1");
        Check(Sync.MassChangeRatio is > 0 and <= 1, "sync.mass_change_ratio must be 0..1");
        Check(Sync.TimeLimitHours is > 0 and <= 72, "sync.time_limit_hours must be 0..72");

        if (errors.Count > 0) throw new ConfigError("invalid config:\n  " + string.Join("\n  ", errors));
    }

    private static bool TryZone(string id)
    {
        try { TimeZoneInfo.FindSystemTimeZoneById(id); return true; }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException) { return false; }
    }

    public override string ToString() => string.Create(CultureInfo.InvariantCulture,
        $"forum={Forum.BaseUrl}{(Forum.Username.Length > 0 ? $" user={Forum.Username}" : "")} member={Forum.MemberId} data={Paths.DataDir}");
}
