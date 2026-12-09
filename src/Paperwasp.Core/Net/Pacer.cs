using System.Globalization;
using Paperwasp.Config;

namespace Paperwasp.Net;

/// <summary>
/// One request in flight, a random gap between requests measured from the end of the previous response,
/// never below the 2-second floor, slowing down automatically when the server slows (brief §3.2, §8.5).
/// </summary>
public sealed class Pacer
{
    private readonly PacingConfig _cfg;
    private readonly IClock _clock;
    private readonly Random _rng;
    private readonly Action<string> _log;
    private readonly Queue<double> _durations = new();
    private double? _lastEnd;
    private double _nextGap;
    private double _floor = HardLimits.MinDelayFloor;
    private int _goodStreak;
    private bool _inFlight;

    public double Multiplier { get; private set; } = 1.0;
    public double NextGap => _nextGap;
    public double Floor => _floor;

    public Pacer(PacingConfig cfg, IClock clock, Random rng, Action<string>? log = null)
    {
        if (cfg.MinDelay < HardLimits.MinDelayFloor) throw new ArgumentException($"min_delay below the {HardLimits.MinDelayFloor} s hard floor");
        if (cfg.MaxDelay < cfg.MinDelay) throw new ArgumentException("max_delay below min_delay");
        _cfg = cfg; _clock = clock; _rng = rng; _log = log ?? (_ => { });
    }

    /// <summary>Seconds until the next request may start (0 when it may start now).</summary>
    public double TimeUntilNext => _lastEnd is { } end ? Math.Max(0, Math.Max(_nextGap, _floor) - (_clock.Monotonic - end)) : 0;

    /// <summary>The last response durations (newest last, at most 200).</summary>
    public IReadOnlyCollection<double> Durations => _durations;

    /// <summary>For a robots.txt Crawl-delay longer than ours.</summary>
    public void RaiseFloor(double seconds)
    {
        if (seconds > _floor) { _floor = seconds; _log($"pacing floor raised to {seconds:0.0} s"); }
        _nextGap = Math.Max(_nextGap, _floor);
    }

    /// <summary>Waits until the gap since the last response has passed, then marks a request in flight.</summary>
    public void BeforeRequest(CancellationToken ct)
    {
        if (_inFlight) throw new InvalidOperationException("a second request was started while one is in flight");
        if (_lastEnd is { } end)
        {
            var wait = Math.Max(_nextGap, _floor) - (_clock.Monotonic - end);
            if (wait > 0) _clock.Sleep(TimeSpan.FromSeconds(wait), ct);
        }
        _inFlight = true;
    }

    /// <summary>Back-off or Retry-After wait; it counts as the gap.</summary>
    public void WaitExtra(double seconds, CancellationToken ct)
    {
        if (_inFlight) throw new InvalidOperationException("WaitExtra during a request");
        if (seconds > 0) _clock.Sleep(TimeSpan.FromSeconds(seconds), ct);
    }

    /// <summary>Requests that had to open a new connection (the server drops idle ones after ~15 s).</summary>
    public int NewConnections { get; private set; }

    /// <summary>
    /// Marks the request finished. duration is null when no response arrived; setup is the part of it spent
    /// opening a new connection (null when one was reused). The slow-down rule judges the server's own time,
    /// duration minus setup, so our own reconnects after long gaps never read as a slow server (D18).
    /// </summary>
    public void AfterResponse(double? duration, double? setup = null)
    {
        _inFlight = false;
        _lastEnd = _clock.Monotonic;
        if (setup is not null) NewConnections++;
        if (duration is { } d) Observe(Math.Max(0, d - (setup ?? 0)));
        var gap = (_cfg.MinDelay + _rng.NextDouble() * (_cfg.MaxDelay - _cfg.MinDelay)) * Multiplier;
        _nextGap = Math.Max(Math.Max(gap, HardLimits.MinDelayFloor), _floor);
    }

    private const int Window = 5;
    private int _sinceRaise = Window;

    private void Observe(double d)
    {
        _durations.Enqueue(d);
        while (_durations.Count > 200) _durations.Dequeue();
        _sinceRaise++;
        if (_durations.Count < 10) return;
        var all = _durations.ToArray();
        var recent = all[^Window..].Average();
        var sorted = all.Order().ToArray();
        var median = sorted.Length % 2 == 1 ? sorted[sorted.Length / 2] : (sorted[sorted.Length / 2 - 1] + sorted[sorted.Length / 2]) / 2;
        if (recent > _cfg.SlowRatio * median)
        {
            _goodStreak = 0;
            // One step per window of fresh responses: a single spike stays in the window for 5 responses and
            // must not count 5 times; a slowdown that lasts keeps stepping up every 5 responses to the cap.
            if (_sinceRaise < Window) return;
            var next = Math.Min(Multiplier * _cfg.SlowStep, _cfg.SlowMax);
            if (next > Multiplier)
            {
                _log(string.Create(CultureInfo.InvariantCulture,
                    $"server slower (last 5 mean {recent:0.00} s vs median {median:0.00} s): delay x{next:0.##}"));
                Multiplier = next;
                _sinceRaise = 0;
            }
            return;
        }
        if (++_goodStreak >= _cfg.RelaxAfter && Multiplier > 1.0)
        {
            Multiplier = Math.Max(1.0, Multiplier / 1.5);
            _goodStreak = 0;
            _log(string.Create(CultureInfo.InvariantCulture, $"server back to normal: delay x{Multiplier:0.##}"));
        }
    }
}

/// <summary>Exponential back-off with jitter for transient failures (brief §8.5).</summary>
public sealed class Backoff(BackoffConfig cfg, Random rng)
{
    public int Consecutive { get; private set; }
    public bool Exhausted => Consecutive >= cfg.MaxConsecutiveFailures;

    /// <summary>Counts a failure and returns the wait in seconds.</summary>
    public double Failure()
    {
        Consecutive++;
        var raw = Math.Min(cfg.BaseDelay * Math.Pow(2, Consecutive - 1), cfg.MaxDelay) * (0.85 + rng.NextDouble() * 0.30);
        return Math.Clamp(raw, cfg.BaseDelay, Math.Min(cfg.MaxDelay, HardLimits.MaxBackoffSeconds));
    }

    public void Success() => Consecutive = 0;

    /// <summary>Retry-After as delta-seconds or an HTTP date; null if absent or unreadable.</summary>
    public static double? ParseRetryAfter(string? value, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        value = value.Trim();
        if (long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var secs)) return secs;
        if (DateTimeOffset.TryParseExact(value, "r", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at))
            return Math.Max(0, (at - now).TotalSeconds);
        return null;
    }
}

/// <summary>An optional window (in its own IANA zone) in which no request is made.</summary>
public sealed class QuietHours
{
    private readonly TimeOnly? _start, _end;
    private readonly TimeZoneInfo? _zone;

    public QuietHours(QuietHoursConfig cfg)
    {
        if (cfg.Start.Length == 0 && cfg.End.Length == 0) return;
        _start = TimeOnly.ParseExact(cfg.Start, "HH:mm", CultureInfo.InvariantCulture);
        _end = TimeOnly.ParseExact(cfg.End, "HH:mm", CultureInfo.InvariantCulture);
        _zone = TimeZoneInfo.FindSystemTimeZoneById(cfg.Timezone);
    }

    public bool IsQuiet(DateTimeOffset utcNow)
    {
        if (_start is not { } s || _end is not { } e || _zone is null) return false;
        var local = TimeOnly.FromDateTime(TimeZoneInfo.ConvertTime(utcNow, _zone).DateTime);
        return s <= e ? local >= s && local < e : local >= s || local < e;
    }
}
