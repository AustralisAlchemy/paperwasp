using System.Diagnostics;
using System.Globalization;
using Microsoft.Extensions.Hosting;
using Paperwasp.App;
using Paperwasp.Cli.Menu;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Storage;

namespace Paperwasp.Cli;

/// <summary>paperwasp serve [--port N] [--no-browser] [--reindex]: the local reader (milestone 10, D27). Offline.</summary>
public static class ServeCommand
{
    public static int Run(Args a, AppConfig cfg, TextWriter o, TextWriter err)
    {
        var port = ReaderApp.DefaultPort;
        if (a.Option("--port") is { } ps && (!int.TryParse(ps, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port is < 1024 or > 65535))
        {
            err.WriteLine("--port must be 1024..65535");
            return 2;
        }
        var archive = RunContext.ArchivePath(cfg);
        if (!File.Exists(archive)) { err.WriteLine($"No archive in {cfg.Paths.DataDir} yet."); return 1; }
        using (var c = Db.OpenReadOnly(archive))
            if (c.UserVersion() < Archive.ContentVersion) { err.WriteLine("The archive has no content tables yet."); return 1; }

        var indexPath = SearchIndex.PathFor(cfg.Paths.DataDir);
        if (a.Flags.Contains("--reindex"))
            foreach (var f in new[] { indexPath, indexPath + "-wal", indexPath + "-shm" })
                if (File.Exists(f)) File.Delete(f);
        void Log(string m) { lock (o) o.WriteLine($"  {DateTime.Now:HH:mm:ss} {m}"); }
        using var state = new ReaderState(cfg, Log);
        o.WriteLine("Updating the search index (the first time takes a few minutes; later only new and changed posts)...");
        var sw = Stopwatch.StartNew();
        var last = DateTime.MinValue;
        var showedProgress = false;
        state.Refresh((done, total) =>
        {
            if ((DateTime.UtcNow - last).TotalMilliseconds < 250 && done < total) return;
            last = DateTime.UtcNow;
            showedProgress = true;
            ColorConsole.Progress(o, "indexing", done, total, sw.Elapsed);
        });
        if (showedProgress) ColorConsole.EndProgress();
        if (state.IndexError is { } ie) o.WriteLine($"  WARN search index: {ie} (browsing still works)");

        var app = ReaderApp.Build(cfg, state, port);
        try { app.StartAsync().GetAwaiter().GetResult(); }
        catch (IOException e)
        {
            err.WriteLine($"Can't listen on 127.0.0.1:{port} ({e.Message}). Is the reader already running? Try --port {port + 1}.");
            return 1;
        }
        var url = $"http://127.0.0.1:{port}/";
        o.WriteLine($"Reader at {url}  (this computer only; read-only; nothing is fetched from the forum)");
        o.WriteLine("A crawl or sync can run at the same time; the search index catches up every 10 minutes. Ctrl+C stops the reader.");
        if (!a.Flags.Contains("--no-browser")) OpenBrowser(url);
        using var timer = new Timer(_ => state.Refresh(), null, TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(10));
        app.WaitForShutdownAsync().GetAwaiter().GetResult();
        o.WriteLine("Reader stopped.");
        return 0;
    }

    private static void OpenBrowser(string url)
    {
        try
        {
            if (OperatingSystem.IsWindows()) Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose();
            else Process.Start(new ProcessStartInfo("xdg-open", url) { UseShellExecute = false })?.Dispose();
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { }
    }
}
