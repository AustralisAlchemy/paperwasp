using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Crawl;

/// <summary>What the host supplies: production defaults, or fakes in tests.</summary>
public sealed class HostOptions
{
    /// <summary>The HTTP handler factory; null = <see cref="Fetcher.CreateHandler"/>. Tests pass the fake forum.</summary>
    public Func<HttpMessageHandler>? Handler { get; init; }
    public ICredentialStore? Credentials { get; init; }
    public IClock? Clock { get; init; }
    public Random? Rng { get; init; }
    /// <summary>Extra log sink (the console).</summary>
    public Action<LogLevel, string>? Sink { get; init; }
    public LogLevel MinLevel { get; init; } = LogLevel.Info;
}

/// <summary>
/// Everything one networked run needs, opened in a safe order: run lock (and the other tool's lock), logs,
/// raw store, archive, recorder (the single response hook), saved cookies, fetcher, login, queue.
/// </summary>
public sealed class RunContext : IDisposable
{
    public required AppConfig Config { get; init; }
    public required IClock Clock { get; init; }
    public required SecretRegistry Secrets { get; init; }
    public required Log Log { get; init; }
    public required RawStore Raw { get; init; }
    public required Archive Archive { get; init; }
    public required Recorder Recorder { get; init; }
    public required CookieJar Jar { get; init; }
    public required CookieStore Cookies { get; init; }
    public required Fetcher Fetcher { get; init; }
    public required Login Login { get; init; }
    public required WorkQueue Queue { get; init; }
    public RunLock? Lock { get; init; }

    public static string RawPath(AppConfig c) => Path.Combine(c.Paths.DataDir, "raw.sqlite");
    public static string ArchivePath(AppConfig c) => Path.Combine(c.Paths.DataDir, "archive.sqlite");
    public static string LogDir(AppConfig c) => Path.Combine(c.Paths.DataDir, "logs");

    public static RunContext Open(AppConfig cfg, HostOptions host, IEnumerable<string> args, bool takeLock = true)
    {
        var clock = host.Clock ?? SystemClock.Instance;
        var lk = takeLock ? RunLock.Acquire(cfg.Paths.DataDir, cfg.Paths.ForeignLocks, args) : null;
        RawStore? raw = null;
        Archive? archive = null;
        Fetcher? fetcher = null;
        try
        {
            var secrets = new SecretRegistry();
            var log = new Log(new LogRedactor(secrets), clock) { MinLevel = host.MinLevel };
            log.AddDailyFile(LogDir(cfg), "paperwasp");
            if (host.Sink is not null) log.AddSink(host.Sink);
            raw = new RawStore(RawPath(cfg), secrets, () => clock.UtcNow);
            archive = new Archive(ArchivePath(cfg), clock);
            var recorder = new Recorder(raw, archive);
            var jar = new CookieJar();
            var creds = host.Credentials ?? SecretStores.Credentials(cfg);
            var cookies = SecretStores.Cookies(cfg, creds);
            if (cookies.TryLoad(jar, clock.UtcNow)) log.Info($"saved session loaded ({jar.Describe()})");
            var handler = host.Handler?.Invoke() ?? Fetcher.CreateHandler(cfg.Http);
            fetcher = new Fetcher(cfg, handler, recorder, jar, secrets, log, clock, host.Rng);
            var login = new Login(cfg, fetcher, creds, cookies, log, clock);
            var queue = new WorkQueue(archive, fetcher.Policy.Urls, clock);
            return new RunContext
            {
                Config = cfg, Clock = clock, Secrets = secrets, Log = log, Raw = raw, Archive = archive, Recorder = recorder,
                Jar = jar, Cookies = cookies, Fetcher = fetcher, Login = login, Queue = queue, Lock = lk,
            };
        }
        catch
        {
            fetcher?.Dispose();
            archive?.Dispose();
            raw?.Dispose();
            lk?.Dispose();
            throw;
        }
    }

    private Parsers.Validate? _validate;
    /// <summary>The structure checks for this config (for RunnerOptions.Checks and Fetcher.Fetch).</summary>
    public Parsers.Validate Validate => _validate ??= new(Config);

    public Runner NewRunner() => new(Config, Fetcher, Login, Archive, Queue, Recorder, Log, Clock);

    /// <summary>Applies newly stored responses to the content tables and logs the outcome (RunnerOptions.CatchUp).</summary>
    public void CatchUp()
    {
        var st = new Extract.Extractor(Config, Archive, Raw).CatchUp();
        Log.Info($"tables {(st.Rebuilt ? "rebuilt" : "caught up")}: {st.Applied} page(s) applied, {st.Failed} failed, up to raw {st.LastRawId}");
        foreach (var f in st.Failures) Log.Warn($"extract: {f}");
    }

    public void Dispose()
    {
        Fetcher.Dispose();
        Archive.Dispose();
        Raw.Dispose();
        Lock?.Dispose();
    }
}
