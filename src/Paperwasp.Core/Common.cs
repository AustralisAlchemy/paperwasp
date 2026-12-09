using System.Diagnostics;
using Paperwasp.Net;

namespace Paperwasp;

/// <summary>Wall clock, monotonic clock and sleeping, injected so tests run instantly.</summary>
public interface IClock
{
    DateTimeOffset UtcNow { get; }
    /// <summary>Seconds on a monotonic clock.</summary>
    double Monotonic { get; }
    /// <summary>Sleeps; throws OperationCanceledException when the token is cancelled.</summary>
    void Sleep(TimeSpan duration, CancellationToken ct);
}

public sealed class SystemClock : IClock
{
    public static readonly SystemClock Instance = new();
    private readonly Stopwatch _sw = Stopwatch.StartNew();
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
    public double Monotonic => _sw.Elapsed.TotalSeconds;
    public void Sleep(TimeSpan duration, CancellationToken ct)
    {
        if (duration <= TimeSpan.Zero) { ct.ThrowIfCancellationRequested(); return; }
        if (ct.WaitHandle.WaitOne(duration)) ct.ThrowIfCancellationRequested();
    }
}

public static class Iso
{
    public static string Utc(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>A reason to stop the run cleanly. Carries the response that caused it, if any.</summary>
public class StopRun(string message, FetchResult? result = null) : Exception(message)
{
    public FetchResult? Result { get; } = result;
}

public sealed class Blocked(string message, FetchResult? result = null) : StopRun(message, result);
public sealed class Maintenance(string message, FetchResult? result = null) : StopRun(message, result);
public sealed class TooManyFailures(string message, FetchResult? result = null) : StopRun(message, result);
public sealed class RobotsBlocked(string message) : StopRun(message);
public sealed class BudgetExhausted(string message) : StopRun(message);
public sealed class QuietHoursNow(string message) : StopRun(message);
public sealed class LoginError(string message, FetchResult? result = null) : StopRun(message, result);
public sealed class CredentialError(string message, FetchResult? result = null) : StopRun(message, result);

/// <summary>An allowlist refusal: the request is never made.</summary>
public sealed class Refused(string reason, string url) : Exception($"refused ({reason}): {url}")
{
    public string Reason { get; } = reason;
    public string Url { get; } = url;
}

/// <summary>A page that doesn't look as expected: keep the raw page, mark the item parse_failed (class 7).</summary>
public sealed class UnexpectedStructure(string message) : Exception(message);
