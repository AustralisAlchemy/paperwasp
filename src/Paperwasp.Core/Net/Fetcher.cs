using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using Paperwasp.Config;
using Paperwasp.Sys;

namespace Paperwasp.Net;

/// <summary>One HTTP exchange: what was asked, what came back, and how it was classified.</summary>
public sealed record FetchResult
{
    public required Request Request { get; init; }
    public required string Url { get; init; }
    public required string Method { get; init; }
    /// <summary>0 when no response arrived.</summary>
    public required int Status { get; init; }
    /// <summary>Lower-case names; repeated headers joined with ", ".</summary>
    public required IReadOnlyDictionary<string, string> Headers { get; init; }
    public IReadOnlyList<string> SetCookies { get; init; } = [];
    public required byte[] Body { get; init; }
    public required RClass Class { get; init; }
    public required string Reason { get; init; }
    public long? MemberId { get; init; }
    public required DateTimeOffset FetchedAt { get; init; }
    public DateTimeOffset? ServerDate { get; init; }
    public double? Duration { get; init; }
    /// <summary>Seconds spent opening a new connection (TCP+TLS) inside Duration; null when one was reused.</summary>
    public double? ConnectSetup { get; init; }
    /// <summary>Earlier hops of a redirect chain, in order.</summary>
    public IReadOnlyList<FetchResult> PreviousHops { get; init; } = [];
    /// <summary>For an accepted redirect: the request followed next.</summary>
    public Request? RedirectTo { get; init; }
    /// <summary>For a refused redirect: the Location that wasn't followed.</summary>
    public string? RefusedLocation { get; init; }

    public bool IsText => IsTextType(Headers.TryGetValue("content-type", out var t) ? t : null);

    public static bool IsTextType(string? contentType) =>
        string.IsNullOrEmpty(contentType)
        || contentType.StartsWith("text/", StringComparison.OrdinalIgnoreCase)
        || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
        || contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
        || contentType.Contains("html", StringComparison.OrdinalIgnoreCase);

    private string? _text;
    private byte[]? _textOf;

    /// <summary>The body as UTF-8 with U+FFFD for invalid bytes (for parsing only); decoded once per body.</summary>
    public string Text
    {
        get
        {
            if (!IsText) return "";
            if (_text is null || !ReferenceEquals(_textOf, Body)) { _text = Encoding.UTF8.GetString(Body); _textOf = Body; }
            return _text;
        }
    }
}

/// <summary>What the fetcher is doing, for live displays: waiting for the gap, sending, or done with a response.</summary>
public enum FetchPhase { Waiting, Sending, Received }

/// <param name="WaitSeconds">For Waiting: how long until the request starts.</param>
/// <param name="Why">For Waiting: "pacing", "back-off" or "maintenance".</param>
public sealed record FetchActivity(FetchPhase Phase, Request Request, string Url, double WaitSeconds = 0, string? Why = null, FetchResult? Result = null, long? BytesOverride = null);

/// <summary>Receives every exchange before the fetcher acts on it (the raw store, then the fetch log).</summary>
public interface IResponseHook
{
    void Record(FetchResult result);
}

/// <summary>
/// THE ONLY code that talks to the network (brief §3.1, §8.4). Every URL is built from a typed request and
/// must pass the allowlist; one request at a time through the pacer; no automatic redirects; every exchange
/// goes to the response hook before anything else happens.
/// </summary>
public sealed class Fetcher : IDisposable
{
    private readonly AppConfig _cfg;
    private readonly HttpClient _client;
    private readonly IResponseHook _hook;
    private readonly IClock _clock;
    private readonly Log _log;
    private readonly QuietHours _quiet;
    private Robots? _robots;

    public AllowlistPolicy Policy { get; }
    public Pacer Pacer { get; }
    public Backoff Backoff { get; }
    public CookieJar Jar { get; }
    public SecretRegistry Secrets { get; }
    public long RequestsSent { get; private set; }
    public long BytesReceived { get; private set; }
    public CancellationToken Cancel { get; set; }
    /// <summary>Live progress for displays. Observers must not throw; exceptions are swallowed.</summary>
    public event Action<FetchActivity>? Activity;

    private void Notify(FetchActivity a)
    {
        try { Activity?.Invoke(a); }
        catch (Exception e) when (e is not OperationCanceledException) { }
    }

    /// <summary>
    /// The production handler. Lives here so that no other type constructs a network handler (the
    /// network-isolation test checks the compiled code). connectCallback lets a test prove no socket opens.
    /// </summary>
    public static HttpMessageHandler CreateHandler(HttpConfig http,
        Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>>? connectCallback = null)
    {
        var h = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.All,
            MaxConnectionsPerServer = 1,
            ConnectTimeout = TimeSpan.FromSeconds(http.ConnectTimeout),
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            UseCookies = false,
        };
        if (connectCallback is not null) h.ConnectCallback = connectCallback;
        // Runs once per new connection, after TCP and TLS are set up: stamps the request that opened it, so
        // the pacer can tell the server's own time from our reconnect cost (D18).
        h.PlaintextStreamFilter = (ctx, _) =>
        {
            ctx.InitialRequestMessage.Options.Set(ConnectedAt, Stopwatch.GetTimestamp());
            return ValueTask.FromResult(ctx.PlaintextStream);
        };
        return h;
    }

    /// <summary>Set on a request that opened a new connection: when TCP+TLS were ready (Stopwatch ticks).</summary>
    public static readonly HttpRequestOptionsKey<long> ConnectedAt = new("paperwasp.connected_at");

    public Fetcher(AppConfig cfg, HttpMessageHandler handler, IResponseHook hook, CookieJar jar, SecretRegistry secrets,
        Log log, IClock? clock = null, Random? rng = null)
    {
        _cfg = cfg;
        _hook = hook ?? throw new ArgumentNullException(nameof(hook));
        _clock = clock ?? SystemClock.Instance;
        rng ??= new Random();
        _log = log;
        Jar = jar;
        Secrets = secrets;
        Policy = new AllowlistPolicy(cfg);
        Pacer = new Pacer(cfg.Pacing, _clock, rng, m => _log.Info(m));
        Backoff = new Backoff(cfg.Backoff, rng);
        _quiet = new QuietHours(cfg.QuietHours);
        _client = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        jar.OnStored = c => Secrets.Add(c.Value);
        foreach (var c in jar.All) Secrets.Add(c.Value);
        if (!cfg.Http.ReadRobotsTxt) _robots = Robots.AllowAll();
    }

    public void Dispose() => _client.Dispose();

    /// <summary>Reads robots.txt when enabled (D30: off). Obeys a longer Crawl-delay.</summary>
    public void LoadRobots()
    {
        if (!_cfg.Http.ReadRobotsTxt) { _robots = Robots.AllowAll(); return; }
        var r = Fetch(Request.Robots());
        _robots = r.Class switch
        {
            RClass.Valid => Robots.Parse(r.Text),
            RClass.NotFound => Robots.AllowAll(),
            _ => throw new StopRun($"robots.txt could not be read: {r.Reason}", r),
        };
        if (_robots.CrawlDelay(_cfg.Http.UserAgent) is { } d) Pacer.RaiseFloor(d);
    }

    /// <summary>
    /// Fetches a typed request, following only allowlisted redirects (max 3 hops). Transient failures are
    /// retried with back-off up to maxTries (default attempts_per_page), then returned for the caller to set
    /// aside. Blocked and maintenance responses throw.
    /// </summary>
    public FetchResult Fetch(Request request, IReadOnlyList<KeyValuePair<string, string>>? form = null,
        StructureCheck? check = null, string? etag = null, string? lastModified = null, int? maxTries = null)
    {
        if (request.Kind == Kind.LoginPost && form is null) throw new ArgumentException("the login POST needs its form");
        if (request.Kind != Kind.LoginPost && form is not null) throw new ArgumentException("only the login POST sends a form");
        var hops = new List<FetchResult>();
        var current = request;
        var tries = Math.Max(1, maxTries ?? _cfg.Backoff.AttemptsPerPage);
        while (true)
        {
            var url = Policy.Urls.UrlFor(current);
            var method = current.Method;
            var checkedReq = Allowlist.Check(Policy, url, method);
            if (checkedReq != current) throw new Refused("URL does not round-trip to its request", url);
            if (_robots is null) throw new StopRun("robots.txt not loaded");
            var pathAndQuery = url[Policy.Urls.Origin.Length..];
            if (!_robots.Allows(_cfg.Http.UserAgent, pathAndQuery)) throw new RobotsBlocked($"robots.txt disallows {url}: stopping (tell the owner)");

            FetchResult result;
            var attempt = 0;
            var maintenanceWaits = 0;
            while (true)
            {
                if (_cfg.Limits.RequestBudget > 0 && RequestsSent >= _cfg.Limits.RequestBudget)
                    throw new BudgetExhausted($"request budget of {_cfg.Limits.RequestBudget} used up");
                if (_quiet.IsQuiet(_clock.UtcNow)) throw new QuietHoursNow("inside the quiet hours");
                attempt++;
                result = SendOnce(current, url, form, check, etag, lastModified) with { PreviousHops = hops.ToArray() };
                Record(result);

                if (result.Class == RClass.Transient)
                {
                    var wait = Backoff.Failure();
                    if (current.Kind == Kind.LoginPost)
                        throw new LoginError($"the login POST failed ({result.Reason}); not retried", result);
                    if (Backoff.Exhausted)
                        throw new TooManyFailures($"{Backoff.Consecutive} transient failures in a row (last: {result.Reason})", result);
                    var ra = Backoff.ParseRetryAfter(result.Headers.GetValueOrDefault("retry-after"), _clock.UtcNow);
                    wait = Math.Min(Math.Max(wait, ra ?? 0), HardLimits.MaxBackoffSeconds);
                    if (attempt >= tries)
                    {
                        _log.Warn($"giving up on {url} for now after {attempt} tries ({result.Reason})");
                        return result;
                    }
                    _log.Info(string.Create(CultureInfo.InvariantCulture, $"transient failure ({result.Reason}); waiting {wait:0} s"));
                    Notify(new FetchActivity(FetchPhase.Waiting, current, url, wait, "back-off"));
                    Pacer.WaitExtra(wait, Cancel);
                    continue;
                }
                Backoff.Success();
                if (result.Class == RClass.Blocked)
                    throw new Blocked($"blocked: {result.Reason} ({url})", result);
                if (result.Class == RClass.Maintenance)
                {
                    if (!_cfg.Backoff.WaitOnMaintenance) throw new Maintenance($"forum in maintenance: {result.Reason}", result);
                    if (++maintenanceWaits > HardLimits.MaxMaintenanceWaits)
                        throw new Maintenance($"forum still in maintenance after {HardLimits.MaxMaintenanceWaits} waits: {result.Reason}", result);
                    var ra = Backoff.ParseRetryAfter(result.Headers.GetValueOrDefault("retry-after"), _clock.UtcNow) ?? 3600;
                    var wait = Math.Min(ra, HardLimits.MaxMaintenanceWaitSeconds);
                    _log.Warn(string.Create(CultureInfo.InvariantCulture, $"maintenance; waiting {wait:0} s"));
                    Notify(new FetchActivity(FetchPhase.Waiting, current, url, wait, "maintenance"));
                    Pacer.WaitExtra(wait, Cancel);
                    attempt--; // maintenance waits don't use up tries
                    continue;
                }
                break;
            }

            if (result.RedirectTo is { } next)
            {
                if (hops.Count >= HardLimits.MaxRedirectHops)
                    return result with { Class = RClass.Unexpected, Reason = "too many redirects", RedirectTo = null };
                hops.Add(result);
                current = next;
                form = null;
                etag = lastModified = null;
                continue;
            }
            return result;
        }
    }

    private void Record(FetchResult result)
    {
        try { _hook.Record(result); }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            throw new StopRun($"the response could not be kept ({e.Message}); nothing may be fetched without being kept", result);
        }
    }

    private FetchResult SendOnce(Request req, string url, IReadOnlyList<KeyValuePair<string, string>>? form,
        StructureCheck? check, string? etag, string? lastModified)
    {
        var uri = new Uri(url);
        using var msg = new HttpRequestMessage(new HttpMethod(req.Method), uri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        msg.Headers.TryAddWithoutValidation("User-Agent", _cfg.Http.UserAgent);
        msg.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8");
        msg.Headers.TryAddWithoutValidation("Accept-Language", "en-AU,en;q=0.9");
        if (Jar.HeaderFor(uri, _clock.UtcNow) is { } cookie) msg.Headers.TryAddWithoutValidation("Cookie", cookie);
        if (req.Kind == Kind.Avatar)
        {
            if (etag is not null) msg.Headers.TryAddWithoutValidation("If-None-Match", etag);
            if (lastModified is not null) msg.Headers.TryAddWithoutValidation("If-Modified-Since", lastModified);
        }
        if (form is not null)
        {
            msg.Content = new FormUrlEncodedContent(form);
            msg.Headers.TryAddWithoutValidation("Origin", Policy.Urls.Origin);
            msg.Headers.TryAddWithoutValidation("Referer", Policy.Urls.UrlFor(Request.LoginPage()));
        }

        if (Pacer.TimeUntilNext is var gap and > 0) Notify(new FetchActivity(FetchPhase.Waiting, req, url, gap, "pacing"));
        Pacer.BeforeRequest(Cancel);
        Notify(new FetchActivity(FetchPhase.Sending, req, url));
        var fetchedAt = _clock.UtcNow; // after the display update, so it is the moment the request goes out
        RequestsSent++;
        var sw = Stopwatch.StartNew();
        var startTicks = Stopwatch.GetTimestamp();
        double? duration = null;
        double? setup = null;
        var status = 0;
        var headers = new Dictionary<string, string>(StringComparer.Ordinal);
        var setCookies = new List<string>();
        byte[] body = [];
        string? failure = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
            timeout.CancelAfter(TimeSpan.FromSeconds(_cfg.Http.ReadTimeout));
            try
            {
                using var resp = _client.Send(msg, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                status = (int)resp.StatusCode;
                foreach (var (k, v) in resp.Headers.Concat(resp.Content.Headers))
                {
                    var name = k.ToLowerInvariant();
                    if (name == "set-cookie") setCookies.AddRange(v);
                    headers[name] = headers.TryGetValue(name, out var prev) ? prev + ", " + string.Join(", ", v) : string.Join(", ", v);
                }
                body = ReadCapped(resp.Content.ReadAsStream(timeout.Token), url, timeout.Token);
                duration = sw.Elapsed.TotalSeconds;
            }
            catch (OperationCanceledException) when (!Cancel.IsCancellationRequested)
            {
                failure = "timeout";
            }
            catch (HttpRequestException e)
            {
                failure = "connection error: " + e.Message;
            }
            catch (IOException e)
            {
                failure = "read error: " + e.Message;
            }
        }
        finally
        {
            if (msg.Options.TryGetValue(ConnectedAt, out var ready) && ready >= startTicks)
                setup = Stopwatch.GetElapsedTime(startTicks, ready).TotalSeconds;
            Pacer.AfterResponse(duration, setup);
        }
        if (failure is not null) { status = 0; headers.Clear(); setCookies.Clear(); body = []; }
        BytesReceived += body.Length;

        if (setCookies.Count > 0) Jar.SetFromResponse(uri, setCookies, _clock.UtcNow);

        var text = FetchResult.IsTextType(headers.GetValueOrDefault("content-type")) ? Encoding.UTF8.GetString(body) : "";
        Classification cls;
        Request? redirectTo = null;
        string? refused = null;
        if (failure is not null)
        {
            cls = new Classification(RClass.Transient, failure, null, null, null);
        }
        else if (Classifier.IsRedirect(status))
        {
            var location = headers.GetValueOrDefault("location");
            redirectTo = Allowlist.RedirectTarget(Policy, req, location);
            var member = Classifier.MemberIdOf(text);
            if (redirectTo is not null)
            {
                cls = new Classification(RClass.Valid, $"redirect to {Policy.Urls.UrlFor(redirectTo)}", member, null, null);
            }
            else
            {
                refused = location ?? "";
                cls = new Classification(RClass.Unexpected, $"redirect not followed: {refused}", member, null, null);
            }
        }
        else
        {
            cls = Classifier.Classify(req, status, headers, text, _cfg.Forum.MemberId, check);
        }

        // Register session values before the exchange is kept, so the page redactor and the allowlist know them.
        foreach (var s in new[] { cls.SessionVar, cls.SessionId })
        {
            Policy.RegisterSessionValue(s);
            Secrets.Add(s);
        }

        DateTimeOffset? serverDate = headers.TryGetValue("date", out var ds)
            && DateTimeOffset.TryParseExact(ds, "r", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var sd) ? sd : null;

        var result = new FetchResult
        {
            Request = req, Url = url, Method = req.Method, Status = status, Headers = headers, SetCookies = setCookies,
            Body = body, Class = cls.Class, Reason = cls.Reason, MemberId = cls.MemberId, FetchedAt = fetchedAt,
            ServerDate = serverDate, Duration = duration, ConnectSetup = setup, RedirectTo = redirectTo, RefusedLocation = refused,
        };
        var conn = setup is { } su ? string.Create(CultureInfo.InvariantCulture, $" [new connection {su:0.00} s]") : "";
        _log.Info(string.Create(CultureInfo.InvariantCulture,
            $"{req.Method} {url} -> {status} {body.Length} B {(duration ?? sw.Elapsed.TotalSeconds):0.00} s{conn} ({cls.Class.Name()}: {cls.Reason})"));
        Notify(new FetchActivity(FetchPhase.Received, req, url, Result: result));
        return result;
    }

    private static byte[] ReadCapped(Stream s, string url, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buf = new byte[81920];
        int n;
        while ((n = s.ReadAsync(buf, ct).AsTask().GetAwaiter().GetResult()) > 0)
        {
            ms.Write(buf, 0, n);
            if (ms.Length > HardLimits.MaxResponseBytes)
                throw new StopRun($"response larger than {HardLimits.MaxResponseBytes / (1024 * 1024)} MB: {url}");
        }
        return ms.ToArray();
    }
}
