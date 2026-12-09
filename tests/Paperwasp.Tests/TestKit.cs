using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

public sealed class FakeClock : IClock
{
    public DateTimeOffset UtcNow { get; private set; } = new(2026, 12, 6, 0, 0, 0, TimeSpan.Zero);
    public double Monotonic { get; private set; } = 1000;
    public List<TimeSpan> Sleeps { get; } = [];
    public double TotalSlept => Sleeps.Sum(s => s.TotalSeconds);

    public void Advance(TimeSpan d) { UtcNow += d; Monotonic += d.TotalSeconds; }
    public void Sleep(TimeSpan duration, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (duration <= TimeSpan.Zero) return;
        Sleeps.Add(duration);
        Advance(duration);
    }
}

public sealed class RecordingHook : IResponseHook
{
    public List<FetchResult> Records { get; } = [];
    public bool Fail { get; set; }
    public void Record(FetchResult result)
    {
        if (Fail) throw new IOException("disk full");
        Records.Add(result);
    }
}

public sealed class NullHook : IResponseHook
{
    public void Record(FetchResult result) { }
}

public sealed class MemoryCredentialStore : ICredentialStore
{
    private readonly Dictionary<string, StoredCredential> _items = new(StringComparer.Ordinal);
    public string Name => "memory (tests)";
    public string? Get(string target) => _items.GetValueOrDefault(target)?.Password;
    public StoredCredential? GetCredential(string target) => _items.GetValueOrDefault(target);
    public void Set(string target, string userName, string secret) => _items[target] = new StoredCredential(userName, secret);
    public bool Delete(string target) => _items.Remove(target);
}

public static class TestKit
{
    public const string Base = "https://www.forum.test/talk/index.php";

    /// <summary>The smallest valid config.toml for the fake forum.</summary>
    public const string MinimalToml = """
        [forum]
        base_url = "https://www.forum.test/talk/index.php"
        username = "testuser"
        member_id = 7482
        """;

    /// <summary>A config for the fake forum (a non-existent .test host: nothing can leak).</summary>
    public static AppConfig Config(Action<AppConfig>? tweak = null)
    {
        var c = new AppConfig();
        c.Forum.BaseUrl = Base;
        c.Forum.Username = "testuser";
        c.Forum.DisplayName = "Tester";
        c.Forum.MemberId = 7482;
        c.Forum.RedirectBoards = [47, 48];
        c.Collections.Default = "vespiary";
        c.Collections.Categories["6"] = "hive";
        c.Mirror.ExtraPaths = ["/vesp.png"];
        c.Mirror.ExtraUrls = ["https://ajax.googleapis.com/ajax/libs/jquery/3.6.3/jquery.min.js"];
        c.Paths.DataDir = Path.Combine(Path.GetTempPath(), "paperwasp-tests");
        c.Paths.ForeignLocks = [];
        tweak?.Invoke(c);
        c.Validate();
        return c;
    }

    public sealed class Rig : IDisposable
    {
        public required AppConfig Config { get; init; }
        public required FakeForum Forum { get; init; }
        public required FakeClock Clock { get; init; }
        public required RecordingHook Hook { get; init; }
        public required Fetcher Fetcher { get; init; }
        public required MemoryCredentialStore Creds { get; init; }
        public required CookieStore CookieStore { get; init; }
        public required List<string> LogLines { get; init; }
        public required Log Log { get; init; }

        private Login? _login;
        public Login Login => _login ??= new Login(Config, Fetcher, Creds, CookieStore, Log, Clock);

        public void Dispose()
        {
            Fetcher.Dispose();
            try { if (File.Exists(CookieStore.Path)) File.Delete(CookieStore.Path); } catch (IOException) { }
        }
    }

    public static Rig MakeRig(Action<AppConfig>? tweak = null, FakeForum? forum = null, bool storePassword = true, CookieJar? jar = null)
    {
        var clock = new FakeClock();
        var cfg = Config(c =>
        {
            c.Paths.CookieFile = Path.Combine(Path.GetTempPath(), "paperwasp-tests", $"cookies-{Guid.NewGuid():N}.dpapi");
            tweak?.Invoke(c);
        });
        forum ??= new FakeForum(clock);
        var secrets = new SecretRegistry();
        var lines = new List<string>();
        var log = new Log(new LogRedactor(secrets), clock).AddSink((l, m) => { lock (lines) lines.Add($"{l}: {m}"); });
        var hook = new RecordingHook();
        var fetcher = new Fetcher(cfg, forum, hook, jar ?? new CookieJar(), secrets, log, clock, new Random(1));
        var creds = new MemoryCredentialStore();
        if (storePassword) creds.Set(cfg.CredentialTarget, cfg.Forum.Username, FakeForum.Password);
        return new Rig
        {
            Config = cfg, Forum = forum, Clock = clock, Hook = hook, Fetcher = fetcher, Creds = creds,
            CookieStore = SecretStores.Cookies(cfg, creds), LogLines = lines, Log = log,
        };
    }
}
