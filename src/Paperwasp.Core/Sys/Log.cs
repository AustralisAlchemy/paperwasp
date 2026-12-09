namespace Paperwasp.Sys;

public enum LogLevel { Debug, Info, Warn, Error }

/// <summary>Every record passes the log redactor before reaching any sink.</summary>
public sealed class Log(LogRedactor redactor, IClock? clock = null)
{
    private readonly List<Action<LogLevel, string>> _sinks = [];
    private readonly IClock _clock = clock ?? SystemClock.Instance;
    public LogLevel MinLevel { get; set; } = LogLevel.Info;
    public LogRedactor Redactor { get; } = redactor;

    public Log AddSink(Action<LogLevel, string> sink) { _sinks.Add(sink); return this; }

    /// <summary>Appends "time LEVEL message" lines to a file (rotation comes with the runner).</summary>
    public Log AddFile(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var gate = new object();
        return AddSink((lvl, msg) =>
        {
            lock (gate) File.AppendAllText(path, $"{Iso.Utc(_clock.UtcNow)} {lvl.ToString().ToUpperInvariant(),-5} {msg}{Environment.NewLine}");
        });
    }

    /// <summary>
    /// One file per UTC day, "prefix-yyyy-MM-dd.txt" in dir; files beyond the newest keepDays are deleted.
    /// </summary>
    public Log AddDailyFile(string dir, string prefix, int keepDays = 90)
    {
        Directory.CreateDirectory(dir);
        var gate = new object();
        string? current = null;
        return AddSink((lvl, msg) =>
        {
            lock (gate)
            {
                var now = _clock.UtcNow;
                var path = Path.Combine(dir, $"{prefix}-{now.UtcDateTime:yyyy-MM-dd}.txt");
                if (path != current)
                {
                    current = path;
                    foreach (var old in Directory.GetFiles(dir, prefix + "-*.txt").Order(StringComparer.Ordinal).SkipLast(keepDays))
                        try { File.Delete(old); } catch (IOException) { }
                }
                File.AppendAllText(path, $"{Iso.Utc(now)} {lvl.ToString().ToUpperInvariant(),-5} {msg}{Environment.NewLine}");
            }
        });
    }

    public void Write(LogLevel level, string message)
    {
        if (level < MinLevel) return;
        var safe = Redactor.Redact(message);
        foreach (var s in _sinks) s(level, safe);
    }

    public void Debug(string m) => Write(LogLevel.Debug, m);
    public void Info(string m) => Write(LogLevel.Info, m);
    public void Warn(string m) => Write(LogLevel.Warn, m);
    public void Error(string m) => Write(LogLevel.Error, m);

    public static Log Null() => new(new LogRedactor(new SecretRegistry()));
}
