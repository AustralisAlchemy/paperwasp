using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Paperwasp.Config;
using Paperwasp.Mirror;
using Paperwasp.Sys;

namespace Paperwasp.Net;

/// <param name="Dest">Absolute path of the file to write.</param>
public sealed record AssetJob(string Url, string Dest, string Kind, string Why);

/// <param name="Status">ok, missing (404/410 or SMF's own not-found page), failed (gave up, refused redirect, too big).</param>
public sealed record AssetOutcome(AssetJob Job, string Status, int Http, long Bytes, string? Sha256, string? ContentType, string? Note,
    double Seconds, int Attempts);

/// <summary>
/// The mirror's downloader (brief §8.17, Py-D46/D48): the only other code allowed to touch the network (the network-
/// isolation test allows exactly Fetcher and this). Every URL passes <see cref="MirrorAllowlist"/>; no redirects are
/// followed; at most <see cref="HardLimits.MirrorMaxConnections"/> connections, each waiting a random min..max gap
/// (never under <see cref="HardLimits.MirrorGapFloor"/> s) after its last response, slowed down when the server slows;
/// a transient failure pauses every connection (back-off, Retry-After), 3 tries per file, 10 failures in a row stop;
/// a block, a challenge, maintenance or a guest page for an attachment stops everything. Bodies stream to
/// &lt;dest&gt;.part (4 GB cap) and are renamed when complete.
/// </summary>
public sealed class AssetFetcher : IDisposable
{
    public const long MaxFileBytes = 4L * 1024 * 1024 * 1024;
    public const int TriesPerFile = 3;

    private readonly AppConfig _cfg;
    private readonly MirrorAllowlist _allow;
    private readonly HttpClient _client;
    private readonly CookieJar _jar;
    private readonly Log _log;
    private readonly IClock _clock;
    private readonly Random _rng;
    private readonly object _gate = new();
    private readonly int _connections;
    private readonly double _minGap, _maxGap;
    private readonly Backoff _backoff;
    private readonly List<double> _ttfb = [];
    private double _multiplier = 1;
    private int _good;
    private double _pausedUntil;
    private StopRun? _stop;
    private readonly ManualResetEventSlim _resume = new(true);
    private int _pausedWorkers;

    private long _requests;
    private long _bytesReceived;
    public CancellationToken Cancel { get; set; }
    public bool PauseRequested => !_resume.IsSet;
    public bool IsPaused => PauseRequested && Volatile.Read(ref _pausedWorkers) > 0;
    public void SetPaused(bool paused) { if (paused) _resume.Reset(); else _resume.Set(); }
    public long Requests { get { lock (_gate) return _requests; } }
    public long BytesReceived { get { lock (_gate) return _bytesReceived; } }
    public double Multiplier { get { lock (_gate) return _multiplier; } }

    public static HttpMessageHandler CreateHandler(HttpConfig http, int connections) => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.All,
        MaxConnectionsPerServer = Math.Clamp(connections, 1, HardLimits.MirrorMaxConnections),
        ConnectTimeout = TimeSpan.FromSeconds(http.ConnectTimeout),
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        UseCookies = false,
    };

    /// <summary>Creates an AssetFetcher using a test handler factory when supplied, else production SocketsHttpHandler.</summary>
    public static AssetFetcher Open(AppConfig cfg, MirrorAllowlist allow, CookieJar jar, Log log, IClock? clock = null,
        Random? rng = null, Func<HttpMessageHandler>? handler = null, int? connections = null, double? minGap = null, double? maxGap = null)
    {
        var conn = Math.Clamp(connections ?? cfg.Mirror.Connections, 1, HardLimits.MirrorMaxConnections);
        return new AssetFetcher(cfg, allow, handler?.Invoke() ?? CreateHandler(cfg.Http, conn), jar, log, clock, rng, conn, minGap, maxGap);
    }

    public AssetFetcher(AppConfig cfg, MirrorAllowlist allow, HttpMessageHandler handler, CookieJar jar, Log log, IClock? clock = null,
        Random? rng = null, int? connections = null, double? minGap = null, double? maxGap = null)
    {
        _cfg = cfg;
        _allow = allow;
        _jar = jar;
        _log = log;
        _clock = clock ?? SystemClock.Instance;
        _rng = rng ?? new Random();
        _connections = Math.Clamp(connections ?? cfg.Mirror.Connections, 1, HardLimits.MirrorMaxConnections);
        _minGap = Math.Max(HardLimits.MirrorGapFloor, minGap ?? cfg.Mirror.MinGap);
        _maxGap = Math.Max(_minGap, maxGap ?? cfg.Mirror.MaxGap);
        _backoff = new Backoff(cfg.Backoff, _rng);
        _client = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public int Connections => _connections;
    public (double Min, double Max) Gap => (_minGap, _maxGap);

    public void Dispose()
    {
        _resume.Dispose();
        _client.Dispose();
    }

    /// <summary>
    /// Downloads every job, <see cref="Connections"/> at a time; <paramref name="done"/> is called (under a lock) after
    /// each file. Throws the <see cref="StopRun"/> that stopped it, or OperationCanceledException.
    /// </summary>
    public void Run(IReadOnlyList<AssetJob> jobs, Action<AssetOutcome> done)
    {
        foreach (var j in jobs) _allow.Check(j.Url); // a job the allowlist refuses is a bug: nothing is sent
        var queue = new Queue<(AssetJob Job, int Attempts)>(jobs.Select(j => (j, 0)));
        var workers = Enumerable.Range(0, Math.Min(_connections, Math.Max(1, jobs.Count))).Select(i => new Thread(() => Worker(queue, done))
        {
            IsBackground = true, Name = $"mirror-{i}",
        }).ToList();
        foreach (var w in workers) w.Start();
        foreach (var w in workers) w.Join();
        Cancel.ThrowIfCancellationRequested();
        if (_stop is not null) throw _stop;
    }

    private void Worker(Queue<(AssetJob Job, int Attempts)> queue, Action<AssetOutcome> done)
    {
        var next = _clock.Monotonic; // this connection's next allowed start
        while (true)
        {
            if (!_resume.IsSet)
            {
                Interlocked.Increment(ref _pausedWorkers);
                try { _resume.Wait(Cancel); }
                catch (OperationCanceledException) { return; }
                finally { Interlocked.Decrement(ref _pausedWorkers); }
            }
            (AssetJob Job, int Attempts) item;
            lock (_gate)
            {
                if (_stop is not null || Cancel.IsCancellationRequested || queue.Count == 0) return;
                item = queue.Dequeue();
            }
            try
            {
                double wait;
                lock (_gate) wait = Math.Max(next, _pausedUntil) - _clock.Monotonic;
                if (wait > 0) _clock.Sleep(TimeSpan.FromSeconds(wait), Cancel);
                lock (_gate) if (_stop is not null) return;
                var outcome = Send(item.Job, item.Attempts + 1);
                lock (_gate)
                {
                    next = _clock.Monotonic + (_minGap + _rng.NextDouble() * (_maxGap - _minGap)) * _multiplier;
                    if (outcome is null) { queue.Enqueue((item.Job, item.Attempts + 1)); continue; } // transient: later, after the pause
                    done(outcome);
                }
            }
            catch (OperationCanceledException) { return; }
            catch (StopRun e)
            {
                lock (_gate) _stop ??= e;
                return;
            }
        }
    }

    /// <summary>One request. Null means a transient failure to try again later (everything paused meanwhile).</summary>
    private AssetOutcome? Send(AssetJob job, int attempt)
    {
        var uri = new Uri(job.Url);
        using var msg = new HttpRequestMessage(HttpMethod.Get, uri) { Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        msg.Headers.TryAddWithoutValidation("User-Agent", _cfg.Http.UserAgent);
        msg.Headers.TryAddWithoutValidation("Accept", job.Kind == "css" ? "text/css,*/*;q=0.1" : "*/*");
        msg.Headers.TryAddWithoutValidation("Accept-Language", "en-AU,en;q=0.9");
        if (_allow.OnForum(job.Url))
            lock (_gate)
                if (_jar.HeaderFor(uri, _clock.UtcNow) is { } cookie) msg.Headers.TryAddWithoutValidation("Cookie", cookie);
        lock (_gate) _requests++;
        var sw = Stopwatch.StartNew();
        int status = 0;
        string? type = null, note = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
            timeout.CancelAfter(TimeSpan.FromSeconds(_cfg.Http.ReadTimeout));
            using var resp = _client.Send(msg, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var ttfb = sw.Elapsed.TotalSeconds;
            status = (int)resp.StatusCode;
            type = resp.Content.Headers.ContentType?.ToString();
            var isHtml = type?.Contains("html", StringComparison.OrdinalIgnoreCase) == true;
            if (Classifier.IsRedirect(status))
                return Done("failed", $"redirect not followed: {resp.Headers.Location}");
            if (status == 503) throw new Maintenance($"the forum answered 503 (maintenance or overload) for {job.Url}");
            if (status is 406 or 429) throw new Blocked($"the forum answered {status} for {job.Url}: stopping (tell the owner)");
            if (status >= 500) return Transient($"HTTP {status}", resp.Headers.RetryAfter?.Delta?.TotalSeconds);
            string? smallText = null;
            if (isHtml || status != 200)
            {
                smallText = ReadText(resp, timeout.Token);
                if (Classifier.IsChallenge(smallText) && Classifier.MemberIdOf(smallText) is null)
                    throw new Blocked($"a challenge or firewall page for {job.Url}: stopping (tell the owner)");
            }
            var member = smallText is null ? null : Classifier.MemberIdOf(smallText);
            if (status is 404 or 410) return Done("missing", $"HTTP {status}");
            if (status is 401 or 403)
            {
                if (member is not null) return Done("missing", $"HTTP {status} (SMF: not found or off limits)");
                throw new Blocked($"HTTP {status} without an SMF page for {job.Url} (firewall?): stopping (tell the owner)");
            }
            if (status != 200) return Done("failed", $"HTTP {status}");
            if (isHtml)
            {
                if (member == 0) throw new StopRun($"a guest page instead of {job.Url}: the session has expired; run the mirror again (it logs in first)");
                return Done("missing", member is null ? "an HTML page instead of a file" : "SMF answered with a page (not found or off limits)");
            }
            Slow(ttfb);
            var (bytes, sha) = Save(resp, job, TimeSpan.FromSeconds(_cfg.Http.ReadTimeout), Cancel);
            lock (_gate) { _bytesReceived += bytes; _backoff.Success(); }
            return new AssetOutcome(job, "ok", status, bytes, sha, type, null, sw.Elapsed.TotalSeconds, attempt);
        }
        catch (OperationCanceledException) when (!Cancel.IsCancellationRequested) { return Transient("timeout", null); }
        catch (HttpRequestException e) { return Transient("connection error: " + e.Message, null); }
        catch (IOException e) when (e is not FileTooBig) { return Transient("read error: " + e.Message, null); }
        catch (FileTooBig e) { return Done("failed", e.Message); }
        finally
        {
            _log.Info(string.Create(CultureInfo.InvariantCulture, $"mirror GET {job.Url} -> {status} {sw.Elapsed.TotalSeconds:0.00} s{(note is null ? "" : " (" + note + ")")}"));
        }

        AssetOutcome Done(string st, string why)
        {
            note = why;
            lock (_gate) _backoff.Success();
            return new AssetOutcome(job, st, status, 0, null, type, why, sw.Elapsed.TotalSeconds, attempt);
        }

        AssetOutcome? Transient(string why, double? retryAfter)
        {
            note = why;
            lock (_gate)
            {
                var wait = Math.Min(Math.Max(_backoff.Failure(), retryAfter ?? 0), HardLimits.MaxBackoffSeconds);
                if (_backoff.Exhausted) throw new TooManyFailures($"{_backoff.Consecutive} failures in a row (last: {why} for {job.Url})");
                if (attempt >= TriesPerFile)
                    return new AssetOutcome(job, "failed", status, 0, null, type, $"gave up after {attempt} tries: {why}", sw.Elapsed.TotalSeconds, attempt);
                _pausedUntil = Math.Max(_pausedUntil, _clock.Monotonic + wait);
                _log.Warn(string.Create(CultureInfo.InvariantCulture, $"mirror: {why} for {job.Url}; every connection pauses {wait:0} s"));
                return null;
            }
        }
    }

    private sealed class FileTooBig(string m) : IOException(m);

    private static string ReadText(HttpResponseMessage resp, CancellationToken ct)
    {
        using var s = resp.Content.ReadAsStream(ct);
        var buf = new byte[1 << 20];
        var n = 0;
        int r;
        while (n < buf.Length && (r = s.ReadAsync(buf.AsMemory(n, buf.Length - n), ct).AsTask().GetAwaiter().GetResult()) > 0) n += r;
        return Encoding.UTF8.GetString(buf, 0, n);
    }

    private static (long Bytes, string Sha) Save(HttpResponseMessage resp, AssetJob job, TimeSpan readTimeout, CancellationToken cancel)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(job.Dest)!);
        var part = job.Dest + ".part";
        long total = 0;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        try
        {
            using (var chunkTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancel))
            using (var src = resp.Content.ReadAsStream(cancel))
            using (var dst = new FileStream(part, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var buf = new byte[81920];
                while (true)
                {
                    chunkTimeout.CancelAfter(readTimeout);
                    var n = src.ReadAsync(buf, chunkTimeout.Token).AsTask().GetAwaiter().GetResult();
                    if (n <= 0) break;
                    total += n;
                    if (total > MaxFileBytes) throw new FileTooBig($"larger than {MaxFileBytes >> 30} GB: not kept");
                    hash.AppendData(buf, 0, n);
                    dst.Write(buf, 0, n);
                }
            }
            File.Move(part, job.Dest, overwrite: true);
        }
        catch
        {
            try { File.Delete(part); } catch (IOException) { }
            throw;
        }
        return (total, Convert.ToHexStringLower(hash.GetHashAndReset()));
    }

    /// <summary>The same slow-down as the crawl (brief §3.2), judged on the time to the first byte.</summary>
    private void Slow(double ttfb)
    {
        lock (_gate)
        {
            _ttfb.Add(ttfb);
            if (_ttfb.Count > 200) _ttfb.RemoveAt(0);
            if (_ttfb.Count < 10) return;
            var sorted = _ttfb.Order().ToList();
            var median = sorted[sorted.Count / 2];
            var recent = _ttfb.TakeLast(5).Average();
            if (recent > _cfg.Pacing.SlowRatio * median && _multiplier < _cfg.Pacing.SlowMax)
            {
                _multiplier = Math.Min(_cfg.Pacing.SlowMax, _multiplier * _cfg.Pacing.SlowStep);
                _good = 0;
                _log.Info(string.Create(CultureInfo.InvariantCulture, $"mirror: the server is slower ({recent:0.00} s vs {median:0.00} s): gaps x{_multiplier:0.##}"));
            }
            else if (_multiplier > 1 && ++_good >= _cfg.Pacing.RelaxAfter)
            {
                _multiplier = Math.Max(1, _multiplier / _cfg.Pacing.SlowStep);
                _good = 0;
                _log.Info(string.Create(CultureInfo.InvariantCulture, $"mirror: the server is back to normal: gaps x{_multiplier:0.##}"));
            }
        }
    }
}
