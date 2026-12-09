using System.Diagnostics;
using System.Globalization;
using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Crawl;

/// <summary>
/// Queues the work a valid page reveals. Runs inside the archive transaction that also marks the item done;
/// throwing <see cref="UnexpectedStructure"/> rolls it back and marks the item parse_failed. Handlers never write
/// content tables: those come from the raw store through the extractor.
/// </summary>
public interface IPageHandler
{
    void Handle(WorkItem item, FetchResult result, WorkQueue queue);
}

public sealed record RunnerOptions
{
    /// <summary>0 = no limit.</summary>
    public int MaxPages { get; init; }
    public int MaxParseFailures { get; init; } = 3;
    /// <summary>The pilot stops at the first parse failure.</summary>
    public bool StopAtFirstParseFailure { get; init; }
    /// <summary>Structure check per request (milestone 3 parsers), or null.</summary>
    public Func<Request, StructureCheck?> Checks { get; init; } = _ => null;
    /// <summary>The handler for an item, or null to just mark it done.</summary>
    public Func<WorkItem, IPageHandler?> Handlers { get; init; } = _ => null;
    /// <summary>Builds tables from the raw store (the extractor, milestone 5); called every CatchUpEvery pages and at the end.</summary>
    public Action? CatchUp { get; init; }
    public int CatchUpEvery { get; init; } = 500;
    public int ProgressEvery { get; init; } = 10;
    public bool KeepAwake { get; init; } = true;
    /// <summary>False for commands that only run their own steps (login-test, recon): queued items wait for a crawl.</summary>
    public bool RunQueueItems { get; init; } = true;
    /// <summary>Called after each queue item and when the queue starts (live displays). Must not throw.</summary>
    public Action<RunProgress>? OnProgress { get; init; }
    /// <summary>Called when the queue has nothing left that is due; true when it queued more work (the run goes on).</summary>
    public Func<bool>? OnQueueEmpty { get; init; }
    /// <summary>Called after each catch-up: a reason to stop the run, or null (the sync's circuit breaker and mass-change stop).</summary>
    public Func<string?>? StopCheck { get; init; }
}

/// <summary>Queue progress after each item, for live displays.</summary>
public sealed record RunProgress(long RunId, int Pages, long Done, long Pending, long Requests, long Bytes, TimeSpan Elapsed,
    IReadOnlyDictionary<string, int> Outcomes, string? LastUrl, IReadOnlyDictionary<string, KindProgress>? ByKind = null);

/// <summary>Queue items of one kind: finished (done or not found), still to do (pending or in progress), and failed.</summary>
public readonly record struct KindProgress(long Done, long Pending, long Failed)
{
    public static Dictionary<string, KindProgress> From(Dictionary<string, Dictionary<string, long>> byKind) =>
        byKind.ToDictionary(kv => kv.Key, kv => new KindProgress(
            kv.Value.GetValueOrDefault(QStatus.Done) + kv.Value.GetValueOrDefault(QStatus.NotFound),
            kv.Value.GetValueOrDefault(QStatus.Pending) + kv.Value.GetValueOrDefault(QStatus.InProgress),
            kv.Value.GetValueOrDefault(QStatus.ParseFailed) + kv.Value.GetValueOrDefault(QStatus.Failed)), StringComparer.Ordinal);
}

public sealed record RunResult(long RunId, string Status, string? Reason, int Pages, long Requests, long Bytes,
    IReadOnlyDictionary<string, int> Outcomes, string? DiagnosticPath);

/// <summary>
/// The crawl loop (brief §8.11). Per item: fetch with its structure check, then act on the class. Order of
/// writes for every page: raw response committed, fetch-log row, then handler rows and the item status in one
/// archive transaction. Ctrl+C sets a flag checked between items and cancels any wait; at most the page in
/// flight is lost, and the next run picks up where this one stopped.
/// </summary>
public sealed class Runner : IRunControl, IDisposable
{
    private readonly AppConfig _cfg;
    private readonly Fetcher _f;
    private readonly Login _login;
    private readonly Archive _archive;
    private readonly WorkQueue _queue;
    private readonly Recorder _recorder;
    private readonly Log _log;
    private readonly IClock _clock;
    private readonly CancellationTokenSource _cts = new();
    private volatile bool _stopRequested;
    private const string UserStop = "stopped by the user";

    public Runner(AppConfig cfg, Fetcher fetcher, Login login, Archive archive, WorkQueue queue, Recorder recorder, Log log, IClock? clock = null)
    {
        _cfg = cfg; _f = fetcher; _login = login; _archive = archive; _queue = queue; _recorder = recorder; _log = log;
        _clock = clock ?? SystemClock.Instance;
        _f.Cancel = _cts.Token;
    }

    /// <summary>For Ctrl+C: finish or abandon the current page, then stop as "interrupted".</summary>
    public void RequestStop()
    {
        _stopRequested = true;
        _cts.Cancel();
        _resume.Set();
    }

    public bool StopRequested => _stopRequested;

    private readonly ManualResetEventSlim _resume = new(true);

    /// <summary>Pause requested: the runner holds before claiming the next item (the page in flight finishes first).</summary>
    public bool PauseRequested => !_resume.IsSet;

    /// <summary>True while the runner is actually holding (no request in flight, nothing claimed).</summary>
    public bool IsPaused { get; private set; }

    /// <summary>Pause or resume between pages. Nothing is cut short: a pause takes effect after the current page.</summary>
    public void SetPaused(bool paused)
    {
        if (paused) _resume.Reset();
        else _resume.Set();
    }

    public void Dispose()
    {
        _cts.Dispose();
        _resume.Dispose();
    }

    /// <summary>Starts a crawl_runs row, runs the queue, ends the row. A session check (if wanted) runs first.</summary>
    public RunResult Execute(string kind, RunnerOptions options, object? notes = null, Action<long>? beforeQueue = null)
    {
        _archive.CloseAbandonedRuns();
        var runId = _archive.StartRun(kind, notes);
        _recorder.RunId = runId;
        _log.Info($"run {runId} ({kind}) started");
        RunResult? result = null;
        try
        {
            using var awake = options.KeepAwake ? Sys.KeepAwake.Start() : null;
            result = RunQueue(runId, options, beforeQueue);
            return result;
        }
        catch (OperationCanceledException)
        {
            _archive.EndRun(runId, "interrupted", UserStop);
            throw;
        }
        catch (Exception e)
        {
            _archive.EndRun(runId, "failed", $"{e.GetType().Name}: {e.Message}");
            _log.Error($"run {runId} failed: {e}");
            throw;
        }
        finally
        {
            _queue.Recover();
            if (result is not null)
            {
                _archive.EndRun(runId, result.Status, result.Reason, new { pages = result.Pages, outcomes = result.Outcomes });
                _log.Info($"run {runId} {result.Status}{(result.Reason is null ? "" : ": " + result.Reason)}");
            }
            _recorder.QueueId = null;
        }
    }

    private RunResult RunQueue(long runId, RunnerOptions o, Action<long>? beforeQueue)
    {
        _queue.Recover();
        var outcomes = new Dictionary<string, int>(StringComparer.Ordinal);
        var pages = 0;
        var parseFailures = 0;
        var sinceCatchUp = 0;
        var sw = Stopwatch.StartNew();
        string? diag = null;
        string? lastUrl = null;
        void Count(string what) => outcomes[what] = outcomes.GetValueOrDefault(what) + 1;
        RunResult Done(string status, string? reason)
        {
            if (o.CatchUp is not null && sinceCatchUp > 0)
            {
                o.CatchUp();
                sinceCatchUp = 0;
                if (o.StopCheck?.Invoke() is { } why && status == "completed") { status = "stopped"; reason = why; }
            }
            return new RunResult(runId, status, reason, pages, _archive.FetchCount(runId), _f.BytesReceived, outcomes, diag);
        }

        try
        {
            beforeQueue?.Invoke(runId);
        }
        catch (OperationCanceledException) { return Done("interrupted", UserStop); }
        catch (StopRun e)
        {
            diag = SaveDiagnostic(e);
            return Done("stopped", e.Message);
        }
        if (!o.RunQueueItems) return Done("completed", null);

        void Report()
        {
            if (o.OnProgress is null) return;
            var byKind = _queue.CountsByKind();
            long done = 0, pending = 0;
            foreach (var s in byKind.Values)
            {
                done += s.GetValueOrDefault(QStatus.Done);
                pending += s.GetValueOrDefault(QStatus.Pending);
            }
            try
            {
                o.OnProgress(new RunProgress(runId, pages, done, pending,
                    _archive.FetchCount(runId), _f.BytesReceived, sw.Elapsed, new Dictionary<string, int>(outcomes), lastUrl,
                    KindProgress.From(byKind)));
            }
            catch (Exception e) when (e is not OperationCanceledException) { }
        }

        while (true)
        {
            Report();
            if (_stopRequested) return Done("interrupted", UserStop);
            if (!_resume.IsSet)
            {
                IsPaused = true;
                _log.Info("paused: nothing will be sent until you resume");
                Report();
                try { _resume.Wait(_cts.Token); }
                catch (OperationCanceledException) { }
                IsPaused = false;
                if (_stopRequested) return Done("interrupted", UserStop);
                _log.Info("resumed");
                Report();
            }
            if (o.MaxPages > 0 && pages >= o.MaxPages) return Done("stopped", $"page limit of {o.MaxPages} reached");
            var item = _queue.Claim();
            if (item is null && o.OnQueueEmpty is not null)
            {
                bool more;
                try { more = o.OnQueueEmpty(); }
                catch (StopRun e) { return Done("stopped", e.Message); }
                if (o.StopCheck?.Invoke() is { } why) return Done("stopped", why);
                if (more) continue;
            }
            if (item is null)
            {
                var waiting = _queue.PendingCount;
                return waiting > 0
                    ? Done("stopped", $"{waiting} item(s) waiting to be retried (next at {_queue.NextDueAt}); run again to continue")
                    : Done("completed", null);
            }
            _recorder.QueueId = item.Id;
            var setAside = item.Attempts > 0 && item.LastError?.StartsWith("set aside", StringComparison.Ordinal) == true;
            FetchResult r;
            try
            {
                _recorder.TakeRecorded();
                r = _f.Fetch(item.Request, check: o.Checks(item.Request), maxTries: setAside ? 1 : null);
            }
            catch (OperationCanceledException)
            {
                _queue.Release(item);
                return Done("interrupted", UserStop);
            }
            catch (Refused e)
            {
                // A queued item the allowlist refuses is a bug: never retried.
                _queue.Finish(item, QStatus.Failed, null, "refused by the allowlist: " + e.Reason);
                _log.Error($"BUG: queued item refused: {e.Message}");
                Count("refused");
                continue;
            }
            catch (StopRun e)
            {
                _queue.Release(item);
                diag = SaveDiagnostic(e);
                return Done("stopped", e.Message);
            }
            var rawId = _recorder.LastRawId;
            lastUrl = item.Url;
            pages++;
            sinceCatchUp++;

            switch (r.Class)
            {
                case RClass.Guest:
                    _log.Warn($"guest page for {item.Url}: the session expired");
                    _queue.Release(item);
                    pages--;
                    try { _login.ReloginAfterExpiry(); }
                    catch (OperationCanceledException) { return Done("interrupted", UserStop); }
                    catch (StopRun e)
                    {
                        diag = SaveDiagnostic(e);
                        return Done("stopped", e.Message);
                    }
                    Count("relogin");
                    break;
                case RClass.NotFound:
                    _queue.Finish(item, QStatus.NotFound, rawId, r.Reason);
                    Count(QStatus.NotFound);
                    break;
                case RClass.Unexpected:
                    _queue.Finish(item, QStatus.ParseFailed, rawId, r.Reason);
                    Count(QStatus.ParseFailed);
                    parseFailures++;
                    _log.Warn($"unexpected page {item.Url}: {r.Reason} (raw {rawId})");
                    if (TooManyParseFailures(o, parseFailures, out var why))
                    {
                        diag = Diagnostics.Write(_cfg.Paths.DataDir, r, _f.Secrets, why);
                        return Done("stopped", why);
                    }
                    break;
                case RClass.Transient:
                    var st = _queue.RetryLater(item, "set aside: " + r.Reason, TimeSpan.FromSeconds(_cfg.Backoff.PageRetryAfter), rawId);
                    _log.Warn(st == QStatus.Failed
                        ? $"giving up on {item.Url} after {WorkQueue.MaxAttempts} rounds: failed ({r.Reason})"
                        : $"set aside {item.Url} for {_cfg.Backoff.PageRetryAfter / 60:0} min ({r.Reason})");
                    Count(st == QStatus.Failed ? QStatus.Failed : "set_aside");
                    break;
                case RClass.Valid:
                    try
                    {
                        _archive.Connection.Tx(() =>
                        {
                            o.Handlers(item)?.Handle(item, r, _queue);
                            _queue.Finish(item, QStatus.Done, rawId);
                        });
                        Count(QStatus.Done);
                    }
                    catch (UnexpectedStructure e)
                    {
                        _queue.Finish(item, QStatus.ParseFailed, rawId, e.Message);
                        Count(QStatus.ParseFailed);
                        parseFailures++;
                        _log.Warn($"unexpected structure in {item.Url}: {e.Message} (raw {rawId})");
                        if (TooManyParseFailures(o, parseFailures, out var why2))
                        {
                            diag = Diagnostics.Write(_cfg.Paths.DataDir, r, _f.Secrets, why2 + ": " + e.Message);
                            return Done("stopped", why2);
                        }
                    }
                    break;
                default:
                    _queue.RetryLater(item, $"{r.Class.Name()}: {r.Reason}", TimeSpan.FromMinutes(10), rawId);
                    Count("retry");
                    break;
            }

            if (o.CatchUp is not null && sinceCatchUp >= o.CatchUpEvery)
            {
                o.CatchUp();
                sinceCatchUp = 0;
                if (o.StopCheck?.Invoke() is { } why) return Done("stopped", why);
            }
            if (o.ProgressEvery > 0 && pages > 0 && pages % o.ProgressEvery == 0)
                _log.Info(Progress(runId, pages, sw.Elapsed, lastUrl));
        }
    }

    private static bool TooManyParseFailures(RunnerOptions o, int failures, out string why)
    {
        if (o.StopAtFirstParseFailure)
        {
            why = "stopping at the first unexpected page (pilot)";
            return true;
        }
        why = $"{failures} unexpected pages: more than max_parse_failures ({o.MaxParseFailures})";
        return failures > o.MaxParseFailures;
    }

    private string? SaveDiagnostic(StopRun e)
    {
        if (e.Result is not { } r) return null;
        try
        {
            var path = Diagnostics.Write(_cfg.Paths.DataDir, r, _f.Secrets, e.Message);
            _log.Info($"diagnostic copy of the page that stopped the run: {path}");
            return path;
        }
        catch (IOException x)
        {
            _log.Warn($"could not write the diagnostic copy: {x.Message}");
            return null;
        }
    }

    private string Progress(long runId, int pages, TimeSpan elapsed, string? lastUrl)
    {
        var counts = _queue.Counts();
        var pending = counts.GetValueOrDefault(QStatus.Pending);
        var done = counts.GetValueOrDefault(QStatus.Done);
        var requests = _archive.FetchCount(runId);
        var perHour = elapsed.TotalHours > 0 ? requests / elapsed.TotalHours : 0;
        var eta = pages > 0 ? TimeSpan.FromSeconds(elapsed.TotalSeconds / pages * pending) : TimeSpan.Zero;
        return string.Create(CultureInfo.InvariantCulture,
            $"progress: {pages} pages this run, {done} done, {pending} queued, {requests} requests, {_f.BytesReceived / 1048576.0:0.0} MB, " +
            $"{perHour:0}/h, ETA {(int)eta.TotalHours}h{eta.Minutes:00}m; last {lastUrl}");
    }
}

/// <summary>What a live display may do to a run: pause or resume between pages, and stop after the current page.</summary>
public interface IRunControl
{
    bool StopRequested { get; }
    bool PauseRequested { get; }
    bool IsPaused { get; }
    void SetPaused(bool paused);
    void RequestStop();
}
