using System.Diagnostics;
using System.Text.Json;

namespace Paperwasp.Sys;

public sealed class RunLockHeld(string message) : Exception(message);

/// <summary>
/// One run at a time: a one-byte OS lock on data\run.lock (released by Windows if the process dies), plus a
/// check that no other tool holds its lock (the Python build's run.lock, brief §1.5).
/// </summary>
public sealed class RunLock : IDisposable
{
    private readonly FileStream _fs;
    private readonly string _infoPath;

    private RunLock(FileStream fs, string infoPath) { _fs = fs; _infoPath = infoPath; }

    public static RunLock Acquire(string dataDir, IEnumerable<string> foreignLocks, IEnumerable<string> args)
    {
        Directory.CreateDirectory(dataDir);
        var path = Path.Combine(dataDir, "run.lock");
        var infoPath = path + ".json";
        var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        try
        {
            if (fs.Length == 0) { fs.WriteByte(0); fs.Flush(); }
            try { fs.Lock(0, 1); }
            catch (IOException)
            {
                throw new RunLockHeld($"another Paperwasp run holds the lock: {Describe(infoPath)}");
            }
            foreach (var foreign in foreignLocks)
            {
                if (IsHeld(foreign))
                    throw new RunLockHeld($"another tool is running against the forum (lock {foreign} is held: {Describe(foreign + ".json")}). Never run two tools at once.");
            }
            var info = new { pid = Environment.ProcessId, started = Iso.Utc(DateTimeOffset.UtcNow), args = args.ToArray(), tool = "paperwasp" };
            File.WriteAllText(infoPath, JsonSerializer.Serialize(info));
            return new RunLock(fs, infoPath);
        }
        catch
        {
            fs.Dispose();
            throw;
        }
    }

    /// <summary>True when another process holds a byte-0 lock on the file.</summary>
    public static bool IsHeld(string lockPath)
    {
        if (!File.Exists(lockPath)) return false;
        FileStream fs;
        try { fs = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete); }
        catch (IOException) { return true; } // opened exclusively by someone: treat as held
        catch (UnauthorizedAccessException) { return true; }
        using (fs)
        {
            try
            {
                fs.Lock(0, 1);
                fs.Unlock(0, 1);
                return false;
            }
            catch (IOException) { return true; }
        }
    }

    private static string Describe(string infoPath)
    {
        try { return File.Exists(infoPath) ? File.ReadAllText(infoPath) : "no details"; }
        catch (IOException) { return "details unreadable"; }
    }

    public void Dispose()
    {
        try { File.Delete(_infoPath); } catch (IOException) { }
        try { _fs.Unlock(0, 1); } catch (IOException) { }
        _fs.Dispose();
    }

    public static bool ProcessAlive(int pid)
    {
        try { using var p = Process.GetProcessById(pid); return !p.HasExited; }
        catch (ArgumentException) { return false; }
    }
}

/// <summary>
/// Keeps the machine from sleeping during a run: SetThreadExecutionState on Windows; on Linux a
/// <c>systemd-inhibit</c> sleep lock held by a child process for the run (nothing if systemd isn't there).
/// </summary>
public static class KeepAwake
{
    private const uint EsContinuous = 0x80000000;
    private const uint EsSystemRequired = 0x00000001;

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern uint SetThreadExecutionState(uint flags);

    public static IDisposable Start()
    {
        if (OperatingSystem.IsWindows())
        {
            SetThreadExecutionState(EsContinuous | EsSystemRequired);
            return new Releaser(() => SetThreadExecutionState(EsContinuous));
        }
        if (OperatingSystem.IsLinux())
        {
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo("systemd-inhibit")
                {
                    UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                };
                foreach (var a in new[] { "--what=sleep:idle", "--who=paperwasp", "--why=archive run in progress", "--mode=block", "cat" })
                    psi.ArgumentList.Add(a);
                var p = System.Diagnostics.Process.Start(psi);
                if (p is not null)
                    return new Releaser(() =>
                    {
                        try { p.StandardInput.Close(); if (!p.WaitForExit(2000)) p.Kill(); } catch (InvalidOperationException) { }
                        p.Dispose();
                    });
            }
            catch (System.ComponentModel.Win32Exception) { } // no systemd-inhibit
        }
        return new Releaser(() => { });
    }

    private sealed class Releaser(Action release) : IDisposable
    {
        private Action? _release = release;
        public void Dispose() { _release?.Invoke(); _release = null; }
    }
}
