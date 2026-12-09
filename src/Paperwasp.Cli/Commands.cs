using System.Reflection;
using Paperwasp.Config;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

/// <summary>Parsed command line: positional words, flags and --name value options.</summary>
public sealed class Args
{
    public List<string> Words { get; } = [];
    public HashSet<string> Flags { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, List<string>> Options { get; } = new(StringComparer.Ordinal);

    private static readonly HashSet<string> ValueOptions = ["--config", "--data-dir", "--url", "--urls-file", "--board", "--max-pages", "--seconds", "--out", "--limit",
        "--release-hold", "--port", "--path", "--connections", "--gap", "--day", "--at", "--top", "--section"];

    public static Args Parse(IEnumerable<string> argv)
    {
        var a = new Args();
        using var e = argv.GetEnumerator();
        while (e.MoveNext())
        {
            var s = e.Current;
            if (ValueOptions.Contains(s))
            {
                if (!e.MoveNext()) throw new ArgumentException($"{s} needs a value");
                if (!a.Options.TryGetValue(s, out var list)) a.Options[s] = list = [];
                list.Add(e.Current);
            }
            else if (s.StartsWith('-')) a.Flags.Add(s);
            else a.Words.Add(s);
        }
        return a;
    }

    public string? Option(string name) => Options.TryGetValue(name, out var v) ? v[^1] : null;
}

public static class Commands
{
    public static string Version => typeof(Commands).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "?";

    public const string Help = """
        Paperwasp: a polite, resumable archiver for an SMF 2.1.7 forum.

        Usage: paperwasp [--config PATH] [--data-dir DIR] [--plain] [-v] <command>
        Run with no arguments in a terminal for the interactive menu.

        Getting Started:
          doctor                      check config, credentials, session, locks and disk space (offline)
          settings [show|set K V]     interactive settings editor (connections, pacing, mirror, sync, paths...)
          credentials set             store forum username and password (masked input; your terminal only)
          credentials check           say whether credentials are stored (never shows the password)
          credentials forget-session  delete the saved login cookies
          login-test [--dry-run]      [net] check saved session or log in (at most 5-6 requests)

        Archiving (Networked — prints plan and request count, waits for 'yes'):
          recon [--url U]... [--urls-file F] [--no-feed] [--dry-run]
                                      board index, pasted pages and the recent-posts feed
          crawl --listings [--max-pages N] [--mirror|--no-mirror] [--dry-run]
                                      step 1: every listing page of every board (exact topic-page count)
          crawl --topics [--max-pages N] [--mirror|--no-mirror] [--dry-run]
                                      step 2: every page of every listed topic (resumable)
          crawl --members [--max-pages N] [--mirror|--no-mirror] [--dry-run]
                                      step 3: member list, every poster's profile and forum avatars
          crawl --board N [--board M]... [--no-children] [--max-pages N] [--mirror|--no-mirror] [--dry-run]
                                      pilot: listings and topic pages of specific board(s)
          sync [--dry-run] [--board N]... [--max-pages N] [--full-walk|--no-full-walk] [--retry-failed] [--mirror|--no-mirror] [--no-backup]
                                      weekly update: changed boards/topics, feed, re-verification, live mirror, backup
          mirror [--dry-run] [--pages-only] [--connections N] [--gap A-B] [--no-attachments]
                                      browsable offline HTML mirror + assets/attachments (--pages-only: offline)

        Browsing & Exports (Offline):
          serve [--port N] [--no-browser] [--reindex]
                                      local web reader & full-text search at http://127.0.0.1:8642/
          stats [--top N] [--section WORD]
                                      detailed archive, crawler, pacing and disk statistics
          status                      runs, work queue and raw store totals
          dump [--out DIR]            export CSV files for Excel (default: data folder\exports)
          backup [--list]             safe VACUUM INTO backup of both stores (--list shows backups)

        Maintenance, Reports & Moving Computers (Offline):
          verify [--limit N] [--no-hashes]
                                      integrity checks: counts vs index, gaps, orphans, raw SHA-256s
          reparse [--twice] [--no-backup]
                                      rebuild every content table from raw.sqlite (--twice: determinism check)
          recon --report              summarise the last recon from stored pages
          crawl --listings|--topics|--board N... --reconcile
                                      reconcile stored pages against the board index
          sync --release-hold RUN     release a circuit-breaker hold and rebuild tables
          set-data-dir [DIR]          save a new data folder in config.toml (override: --data-dir or PAPERWASP_DATA_DIR)
          copy-data [DEST]            safe checked copy of both databases to move to another computer
          schedule install|remove|show [--day D] [--at HH:MM] [--no-wake] [--dry-run]
                                      manage Windows Task Scheduler tasks ("Paperwasp sync" & "Paperwasp check")
          raw verify|train-dict|parse-check|show
                                      low-level raw store inspection and zstd dictionary training
          version                     show the version

        Tips: Set PAPERWASP_CALM=1 for classic blue colours; --plain or NO_COLOR disables ANSI colours.
        """;

    /// <summary>The config path: --config, else config.toml next to the exe, else in the current folder.</summary>
    public static string ConfigPath(Args a)
    {
        if (a.Option("--config") is { } p) return p;
        foreach (var dir in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
        {
            for (var d = new DirectoryInfo(dir); d is not null; d = d.Parent)
            {
                var candidate = Path.Combine(d.FullName, "config.toml");
                if (File.Exists(candidate)) return candidate;
            }
        }
        return "config.toml";
    }

    /// <summary>The environment variable that overrides [paths] data_dir (after --data-dir).</summary>
    public const string DataDirEnvVar = "PAPERWASP_DATA_DIR";

    /// <summary>Loads the config, then applies --data-dir or PAPERWASP_DATA_DIR over [paths] data_dir.</summary>
    public static AppConfig LoadConfig(Args a, Func<string, string?>? env = null)
    {
        var cfg = AppConfig.Load(ConfigPath(a));
        env ??= Environment.GetEnvironmentVariable;
        var dir = a.Option("--data-dir") ?? env(DataDirEnvVar);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            cfg.Paths.DataDir = Path.GetFullPath(dir.Trim());
            cfg.Validate();
        }
        return cfg;
    }

    public static int Run(string[] argv, TextWriter o, TextWriter err, Host? host = null)
    {
        host ??= Host.Default;
        Args a;
        try { a = Args.Parse(argv); }
        catch (ArgumentException e) { err.WriteLine(e.Message); return 2; }
        var cmd = a.Words.FirstOrDefault();
        switch (cmd)
        {
            case null or "help":
                o.WriteLine(Help);
                return 0;
            case "version":
                o.WriteLine($"paperwasp {Version}");
                return 0;
            case "credentials":
                return Credentials(a, LoadConfig(a), o, err);
            case "settings":
                return SettingsCommand.Run(a, ConfigPath(a), o, err);
            case "doctor":
                return Doctor.Run(LoadConfig(a), ConfigPath(a), o);
            case "status":
                return NetCommands.Status(LoadConfig(a), o);
            case "raw":
                return NetCommands.Raw(a, LoadConfig(a), o, err);
            case "login-test":
                return NetCommands.LoginTest(a, LoadConfig(a), o, host);
            case "recon":
                return NetCommands.Recon(a, LoadConfig(a), o, err, host);
            case "crawl":
                return NetCommands.CrawlCmd(a, LoadConfig(a), o, err, host);
            case "reparse":
                return DataCommands.Reparse(a, LoadConfig(a), o, err);
            case "verify":
                return DataCommands.Verify(a, LoadConfig(a), o);
            case "dump":
                return DataCommands.Dump(a, LoadConfig(a), o);
            case "copy-data":
                return DataFolder.Copy(a, LoadConfig(a), o, err, host);
            case "set-data-dir":
                return DataFolder.Set(a, ConfigPath(a), o, err, host);
            case "stats":
                return DataCommands.Stats(a, LoadConfig(a), o);
            case "sync":
                return SyncCommands.Sync(a, LoadConfig(a), o, err, host);
            case "backup":
                return SyncCommands.Backup(a, LoadConfig(a), o, err);
            case "mirror":
                return MirrorCommand.Run(a, LoadConfig(a), o, err, host);
            case "serve":
                return ServeCommand.Run(a, LoadConfig(a), o, err);
            case "schedule":
                return SyncCommands.Schedule(a, ConfigPath(a), o, err);
            default:
                err.WriteLine($"unknown command '{cmd}'. Try: paperwasp help");
                return 2;
        }
    }

    private static int Credentials(Args a, AppConfig cfg, TextWriter o, TextWriter err)
    {
        ICredentialStore store;
        try { store = SecretStores.Credentials(cfg); }
        catch (ConfigError e) { err.WriteLine(e.Message); return 2; }
        var target = cfg.CredentialTarget;
        switch (a.Words.ElementAtOrDefault(1))
        {
            case "set":
                if (Console.IsInputRedirected)
                {
                    err.WriteLine("credentials set needs an interactive terminal (the password is typed with masked input).");
                    return 2;
                }
                while (Console.KeyAvailable) Console.ReadKey(intercept: true);
                var savedCtrlC = Console.TreatControlCAsInput;
                Console.TreatControlCAsInput = true;
                try
                {
                    return PromptCredentials(store, target, cfg.Forum.Username, o, () => Console.ReadKey(intercept: true));
                }
                finally
                {
                    Console.TreatControlCAsInput = savedCtrlC;
                }
            case "check":
                var cred = store.GetCredential(target);
                var has = cred is not null && cred.Password.Length > 0 && (cred.Username.Length > 0 || cfg.Forum.Username.Length > 0);
                o.WriteLine(has ? $"Credentials are stored for {target} in {store.Name}." : $"No credentials stored for {target} in {store.Name}.");
                return has ? 0 : 1;
            case "forget-session":
                var cs = SecretStores.Cookies(cfg, store);
                o.WriteLine(cs.Delete() ? $"Deleted {cs.Path}." : "No saved session.");
                return 0;
            default:
                err.WriteLine("usage: paperwasp credentials set|check|forget-session");
                return 2;
        }
    }

    internal static int PromptCredentials(ICredentialStore store, string target, string fallbackUser, TextWriter o, Func<ConsoleKeyInfo> readKey)
    {
        var existingUser = "";
        try { existingUser = store.GetCredential(target)?.Username ?? ""; }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException or IOException) { }
        var defaultUser = existingUser.Length > 0 ? existingUser : fallbackUser;

        o.WriteLine($"Storing login credentials in {store.Name} ({target}).");
        o.WriteLine("Press Esc or Ctrl+C at any prompt to cancel (Ctrl+U clears the current line).");
        o.WriteLine();
        o.Flush();

        string user;
        while (true)
        {
            var prompt = defaultUser.Length > 0 ? $"Username [{defaultUser}]: " : "Username: ";
            var typed = ReadPrompt(o, prompt, mask: false, readKey);
            if (typed is null) { o.WriteLine("Cancelled; nothing stored."); return 1; }
            user = typed.Trim().Length > 0 ? typed.Trim() : defaultUser;
            if (user.Length > 0) break;
            o.WriteLine("  WARN username cannot be empty; try again or press Esc to cancel.");
        }

        string password;
        while (true)
        {
            var p1 = ReadPrompt(o, "Password: ", mask: true, readKey);
            if (p1 is null) { o.WriteLine("Cancelled; nothing stored."); return 1; }
            if (p1.Length == 0)
            {
                o.WriteLine("  WARN password cannot be empty; try again or press Esc to cancel.");
                continue;
            }
            var p2 = ReadPrompt(o, "Confirm password: ", mask: true, readKey);
            if (p2 is null) { o.WriteLine("Cancelled; nothing stored."); return 1; }
            if (p1 == p2) { password = p1; break; }
            o.WriteLine("  WARN passwords did not match; try again or press Esc to cancel.");
        }

        store.Set(target, user, password);
        o.WriteLine($"  ok   credentials stored for '{user}' in {store.Name}.");
        return 0;
    }

    internal static string? ReadPrompt(TextWriter o, string prompt, bool mask, Func<ConsoleKeyInfo> readKey)
    {
        o.Write(prompt);
        o.Flush();
        var sb = new System.Text.StringBuilder();
        void Erase(int count)
        {
            for (var i = 0; i < count; i++) o.Write("\b \b");
            o.Flush();
        }
        while (true)
        {
            var k = readKey();
            if (k.Key == ConsoleKey.Escape || (k.Key == ConsoleKey.C && k.Modifiers.HasFlag(ConsoleModifiers.Control)))
            {
                o.WriteLine();
                o.Flush();
                return null;
            }
            if (k.Key == ConsoleKey.Enter)
            {
                o.WriteLine();
                o.Flush();
                return sb.ToString();
            }
            if (k.Key == ConsoleKey.U && k.Modifiers.HasFlag(ConsoleModifiers.Control))
            {
                if (sb.Length > 0) { var n = sb.Length; sb.Clear(); Erase(n); }
                continue;
            }
            if (k.Key == ConsoleKey.Backspace)
            {
                if (sb.Length == 0) continue;
                if (k.Modifiers.HasFlag(ConsoleModifiers.Control))
                {
                    var n = sb.Length;
                    sb.Clear();
                    Erase(n);
                }
                else
                {
                    sb.Length--;
                    Erase(1);
                }
                continue;
            }
            if (!char.IsControl(k.KeyChar))
            {
                sb.Append(k.KeyChar);
                o.Write(mask ? '*' : k.KeyChar);
                o.Flush();
            }
        }
    }
}

/// <summary>Offline health checks. Each line: ok / WARN / FAIL.</summary>
public static class Doctor
{
    public static int Run(AppConfig cfg, string configPath, TextWriter o)
    {
        var fails = 0;
        void Line(string status, string text) { o.WriteLine($"  {status,-4} {text}"); if (status == "FAIL") fails++; }

        o.WriteLine($"paperwasp {Commands.Version} doctor");
        Line("ok", $"config valid: {Path.GetFullPath(configPath)}");
        ICredentialStore? store = null;
        try { store = SecretStores.Credentials(cfg); }
        catch (ConfigError e) { Line("FAIL", "credential store: " + e.Message); }
        if (store is not null)
        {
            try
            {
                var cred = store.GetCredential(cfg.CredentialTarget);
                var has = cred is not null && cred.Password.Length > 0 && (cred.Username.Length > 0 || cfg.Forum.Username.Length > 0);
                Line(has ? "ok" : "WARN", $"credentials in {store.Name} ({cfg.CredentialTarget})" + (has ? "" : ": not stored, run `paperwasp credentials set`"));
            }
            catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException or IOException)
            {
                Line("FAIL", $"credential store {store.Name}: {e.Message}");
            }
        }
        if (store is null) Line("WARN", "saved session not checked (no password store)");
        else
        {
            var cookies = SecretStores.Cookies(cfg, store);
            Line("ok", cookies.Exists ? $"saved session: {cookies.Path}" : "no saved session yet (the first login creates one)");
        }

        var data = Path.GetFullPath(cfg.Paths.DataDir);
        var project = Path.GetFullPath(Path.GetDirectoryName(Path.GetFullPath(configPath))!);
        Line(data.StartsWith(project, StringComparison.OrdinalIgnoreCase) ? "FAIL" : "ok", $"data folder outside the project: {data}");
        var synced = new[] { "OneDrive", "Dropbox", "Google Drive", "iCloud" }.FirstOrDefault(s => data.Contains(s, StringComparison.OrdinalIgnoreCase));
        Line(synced is null ? "ok" : "FAIL", synced is null ? "data folder not in a synced folder" : $"data folder is inside {synced}");
        Line(data.StartsWith(@"\\", StringComparison.Ordinal) ? "FAIL" : "ok", "data folder not on a network share");
        try
        {
            var root = Path.GetPathRoot(data)!;
            var drive = new DriveInfo(root);
            if (drive.IsReady)
            {
                var gb = drive.AvailableFreeSpace / 1e9;
                Line(gb < 25 ? "WARN" : "ok", $"free space on {root}: {gb:0} GB ({drive.DriveType}; allow ~25 GB)");
                if (drive.DriveType == DriveType.Removable) Line("WARN", $"{root} is a removable drive");
            }
            else Line("FAIL", $"drive {root} is not ready");
        }
        catch (Exception e) when (e is ArgumentException or IOException) { Line("FAIL", $"can't inspect the data drive: {e.Message}"); }

        var backupRoot = Path.GetPathRoot(Path.GetFullPath(cfg.Paths.BackupDir));
        if (string.Equals(backupRoot, Path.GetPathRoot(data), StringComparison.OrdinalIgnoreCase))
            Line("WARN", "backups are on the same drive as the data: keep an occasional copy elsewhere (D2)");

        var lockPath = Path.Combine(data, "run.lock");
        Line(RunLock.IsHeld(lockPath) ? "WARN" : "ok", RunLock.IsHeld(lockPath) ? "a Paperwasp run is in progress" : "run lock free");
        foreach (var f in cfg.Paths.ForeignLocks)
            Line(RunLock.IsHeld(f) ? "WARN" : "ok", RunLock.IsHeld(f) ? $"another tool is running (lock held: {f})" : $"other tool's lock free: {f}");
        Line(cfg.Safety.StandingPermission ? "WARN" : "ok", cfg.Safety.StandingPermission ? "standing permission is ON" : "standing permission off (D5)");
        o.WriteLine(fails == 0 ? "No failures." : $"{fails} failure(s).");
        return fails == 0 ? 0 : 1;
    }
}
