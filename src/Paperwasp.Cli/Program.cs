using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Paperwasp.Cli.Menu;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Sync;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

public static class Program
{
    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeConsole();

    public static int Main(string[] args)
    {
        if (args.Contains("--scheduled-sync")) return RunScheduled(args);

        Console.OutputEncoding = Encoding.UTF8;
        if (args.Contains("--plain")) ColorConsole.Enabled = false;
        var words = args.Where(a => a != "--plain").ToArray();
        var interactive = !Console.IsInputRedirected && !Console.IsOutputRedirected;
        try
        {
            if (interactive && OnlyGlobalOptions(words))
            {
                var parsed = Args.Parse(words);
                var configPath = Commands.ConfigPath(parsed);
                if (!File.Exists(configPath))
                {
                    var created = FirstRunSetup(parsed.Option("--config") ?? Path.Combine(AppContext.BaseDirectory, "config.toml"));
                    if (created is null) return 1;
                    configPath = created;
                }
                var cfg = Commands.LoadConfig(parsed);
                return MenuApp.Run(() =>
                    {
                        cfg = Commands.LoadConfig(parsed);
                        return new MenuView.Info(Commands.Version, Path.GetFullPath(configPath), cfg.Paths.DataDir, cfg.Forum.BaseUrl);
                    },
                    cmd => RunTyped([.. words, .. cmd], header: false),
                    () => ArchiveSummary.Load(RunContext.ArchivePath(cfg), cfg.Forum.PostsPerPage, cfg));
            }
            return RunTyped(words, header: words.Length > 0 && words[0] is not ("help" or "version"));
        }
        catch (ConfigError e)
        {
            ColorConsole.Fail(e.Message);
            if (interactive && OnlyGlobalOptions(words))
            {
                Console.WriteLine();
                Console.Write("Press any key to exit.");
                Console.ReadKey(intercept: true);
            }
            return 2;
        }
    }

    /// <summary>Headless weekly sync / logon stale-check launched by Task Scheduler (single-exe replacement for Paperwasp.Scheduled).</summary>
    private static int RunScheduled(string[] args)
    {
        if (OperatingSystem.IsWindows()) FreeConsole();
        string? configPath = null;
        var check = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--scheduled-sync") continue;
            if (args[i] == "--config" && i + 1 < args.Length) configPath = args[++i];
            else if (args[i] == "--check") check = true;
            else
            {
                Notify.Toast(ScheduledSync.Title, $"Unknown argument '{args[i]}': nothing done.");
                return 2;
            }
        }
        AppConfig cfg;
        try
        {
            var path = configPath ?? Commands.ConfigPath(new Args());
            cfg = AppConfig.Load(path);
            if (Environment.GetEnvironmentVariable(Commands.DataDirEnvVar) is { Length: > 0 } dir)
            {
                cfg.Paths.DataDir = Path.GetFullPath(dir.Trim());
                cfg.Validate();
            }
        }
        catch (ConfigError e)
        {
            Notify.Toast(ScheduledSync.Title, "Config problem: " + e.Message);
            return 2;
        }
        return check
            ? ScheduledSync.Check(cfg, DateTimeOffset.UtcNow, Notify.Toast)
            : ScheduledSync.Run(cfg, new HostOptions(), Notify.Toast);
    }

    /// <summary>Guided starter config.toml creator when paperwasp.exe is launched interactively in a fresh folder.</summary>
    private static string? FirstRunSetup(string targetPath)
    {
        Console.ResetColor();
        Console.Clear();
        Console.CursorVisible = true;
        ColorConsole.Header("first-run setup");
        Console.WriteLine("No config.toml was found. Let's create one beside paperwasp.exe.");
        Console.WriteLine("Press Esc or Ctrl+C at any prompt to cancel.");
        Console.WriteLine();

        var savedCtrlC = Console.TreatControlCAsInput;
        Console.TreatControlCAsInput = true;
        var output = new StatusWriter(Console.Out);
        try
        {
            string? url;
            while (true)
            {
                url = Commands.ReadPrompt(output, "Forum URL (https://.../index.php): ", mask: false, () => Console.ReadKey(intercept: true));
                if (url is null) return null;
                url = url.Trim();
                if (Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == "https"
                    && u.AbsolutePath.EndsWith("/index.php", StringComparison.Ordinal) && u.Query.Length == 0 && u.IsDefaultPort) break;
                output.WriteLine("  WARN must be an https:// URL ending in /index.php (no query string or custom port).");
            }

            long memberId;
            while (true)
            {
                var rawId = Commands.ReadPrompt(output, "Your numeric member ID (from your forum profile URL): ", mask: false, () => Console.ReadKey(intercept: true));
                if (rawId is null) return null;
                if (long.TryParse(rawId.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out memberId) && memberId > 0) break;
                output.WriteLine("  WARN enter a positive whole number.");
            }

            var display = Commands.ReadPrompt(output, "Display name (optional, Enter to skip): ", mask: false, () => Console.ReadKey(intercept: true));
            if (display is null) return null;

            var defaultData = Path.Combine(AppConfig.UserDataDir, "data");
            var rawData = Commands.ReadPrompt(output, $"Data folder [{defaultData}]: ", mask: false, () => Console.ReadKey(intercept: true));
            if (rawData is null) return null;
            var dataDir = string.IsNullOrWhiteSpace(rawData) ? defaultData : Path.GetFullPath(rawData.Trim().Trim('"'));
            var backupDir = Path.Combine(Path.GetDirectoryName(dataDir) ?? AppConfig.UserDataDir, "paperwasp-backups");

            var toml = $"""
                # Paperwasp configuration. Passwords are never stored here (use `paperwasp credentials set`).

                [forum]
                base_url = {ConfigFile.TomlString(url)}
                display_name = {ConfigFile.TomlString(display.Trim())}
                member_id = {memberId}

                [paths]
                data_dir = {ConfigFile.TomlString(dataDir)}
                backup_dir = {ConfigFile.TomlString(backupDir)}

                [mirror]
                live = true
                """;
            AppConfig.Parse(toml); // verify before writing
            File.WriteAllText(targetPath, toml + "\n", new UTF8Encoding(false));
            output.WriteLine($"  ok   saved {targetPath}");
            output.Flush();
            return targetPath;
        }
        finally
        {
            output.Flush();
            Console.TreatControlCAsInput = savedCtrlC;
        }
    }

    /// <summary>True for no words, or only --config PATH / --data-dir DIR pairs: the menu opens.</summary>
    public static bool OnlyGlobalOptions(string[] words)
    {
        for (var i = 0; i < words.Length; i += 2)
            if (words[i] is not ("--config" or "--data-dir") || i + 1 >= words.Length) return false;
        return true;
    }

    private static int RunTyped(string[] words, bool header)
    {
        if (header) ColorConsole.Header("paperwasp " + string.Join(' ', words.Where(w => !w.StartsWith('-'))));
        var output = new StatusWriter(Console.Out);
        try
        {
            return Commands.Run(words, output, Console.Error);
        }
        catch (StopRun e)
        {
            output.Flush();
            ColorConsole.Fail("Stopped: " + e.Message);
            return 3;
        }
        finally
        {
            output.Flush();
        }
    }
}
