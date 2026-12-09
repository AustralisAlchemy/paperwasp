using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

public class ConfigTests
{
    private static string RepoFile(string name)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Paperwasp.slnx"))) dir = dir.Parent;
        return Path.Combine(dir!.FullName, name);
    }

    [Fact]
    public void The_example_config_loads_and_matches_safe_defaults()
    {
        var c = AppConfig.Load(RepoFile("config.example.toml"));
        Assert.Equal(1234, c.Forum.MemberId);
        Assert.Equal(3.0, c.Pacing.MinDelay);
        Assert.Equal(5.0, c.Pacing.MaxDelay);
        Assert.False(c.Safety.StandingPermission);
        Assert.True(c.Http.ReadRobotsTxt);
        Assert.True(c.Mirror.Live);
        Assert.Equal("paperwasp:forum.example.org", c.CredentialTarget);
    }

    [Theory]
    [InlineData("[pacing]\nmin_delay = 1.0", "hard floor")]
    [InlineData("[pacing]\nmin_delay = 3.0\nmax_delay = 2.5", "max_delay")]
    [InlineData("[mirror]\nconnections = 5", "hard cap")]
    [InlineData("[mirror]\nmin_gap = 0.1", "hard floor")]
    [InlineData("[forum]\nposts_per_page = 100", "posts_per_page")]
    [InlineData("[forum]\nbase_url = \"http://x.test/index.php\"", "base_url")]
    [InlineData("[pacing]\nmin_dealy = 3.0", "unknown key")]
    [InlineData("[pacng]\nmin_delay = 3.0", "unknown config section")]
    [InlineData("[pacing]\nmin_delay = \"fast\"", "expected")]
    [InlineData("[quiet_hours]\nstart = \"22:00\"", "quiet_hours")]
    [InlineData("[quiet_hours]\nstart = \"22:00\"\nend = \"06:00\"\ntimezone = \"Mars/Base\"", "IANA")]
    [InlineData("not toml [", "TOML")]
    public void Bad_configs_are_refused(string toml, string messagePart) =>
        Assert.Contains(messagePart, Assert.Throws<ConfigError>(() => AppConfig.Parse(toml)).Message);
}

public class RunLockTests
{
    private static string TempDir() => Directory.CreateTempSubdirectory("paperwasp-lock-").FullName;

    [Fact]
    public void A_second_run_is_refused_until_the_first_ends()
    {
        var dir = TempDir();
        using (var first = RunLock.Acquire(dir, [], ["sync"]))
        {
            var e = Assert.Throws<RunLockHeld>(() => RunLock.Acquire(dir, [], ["crawl"]));
            Assert.Contains("\"sync\"", e.Message);
        }
        using var again = RunLock.Acquire(dir, [], ["crawl"]);
    }

    [Fact]
    public void A_held_foreign_lock_refuses_the_run()
    {
        var dir = TempDir();
        var foreign = Path.Combine(TempDir(), "run.lock");
        Assert.False(RunLock.IsHeld(foreign)); // missing file: not held
        using (var py = new FileStream(foreign, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite))
        {
            py.WriteByte(0);
            py.Flush();
            py.Lock(0, 1); // what the Python tool does (LockFileEx on byte 0)
            File.WriteAllText(foreign + ".json", "{\"pid\": 1234, \"cmd\": \"smfarc sync\"}");
            Assert.True(RunLock.IsHeld(foreign));
            var e = Assert.Throws<RunLockHeld>(() => RunLock.Acquire(dir, [foreign], ["sync"]));
            Assert.Contains("smfarc sync", e.Message);
            py.Unlock(0, 1);
        }
        Assert.False(RunLock.IsHeld(foreign));
        using var ok = RunLock.Acquire(dir, [foreign], ["sync"]);
    }
}

public class SecretStoreTests
{
    [Fact]
    public void Dpapi_cookie_file_round_trips_and_is_not_plain_text()
    {
        if (!OperatingSystem.IsWindows()) return;
        RoundTrip(new DpapiCookieProtector());
    }

    [Fact]
    public void Key_cookie_file_round_trips_with_the_key_in_the_password_store()
    {
        var creds = new MemoryCredentialStore();
        var protector = new KeyCookieProtector(creds, "paperwasp:forum.test:me:cookie-key");
        RoundTrip(protector);
        Assert.NotNull(creds.Get("paperwasp:forum.test:me:cookie-key")); // a 32-byte key, created on first save
        Assert.Equal(32, Convert.FromBase64String(creds.Get("paperwasp:forum.test:me:cookie-key")!).Length);
        // another key (another machine or user) can't read it
        var data = protector.Protect("secret"u8.ToArray());
        var other = new KeyCookieProtector(new MemoryCredentialStore(), "k");
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => other.Unprotect(data));
        data[^1] ^= 1; // tampered
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => protector.Unprotect(data));
    }

    private static void RoundTrip(ICookieProtector protector)
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory("paperwasp-cookie-").FullName, "cookies.bin");
        var store = new CookieStore(path, protector);
        var now = DateTimeOffset.UtcNow;
        var jar = new CookieJar();
        jar.SetFromResponse(new Uri("https://www.forum.test/"), ["SMFCookie11=verysecretvalue; Max-Age=1000; path=/; domain=.forum.test"], now);
        store.Save(jar);
        Assert.DoesNotContain("verysecretvalue", File.ReadAllText(path));
        var back = new CookieJar();
        Assert.True(store.TryLoad(back, now));
        Assert.Equal("SMFCookie11=verysecretvalue", back.HeaderFor(new Uri("https://www.forum.test/"), now));
        File.WriteAllBytes(path, [1, 2, 3]);
        Assert.False(store.TryLoad(new CookieJar(), now)); // damaged: treated as no session
        Assert.True(store.Delete());
        Assert.False(store.Exists);
    }

    [Fact]
    public void Secret_tool_store_passes_the_secret_on_stdin_never_in_arguments()
    {
        var calls = new List<(IReadOnlyList<string> Args, string? Stdin)>();
        var kept = new Dictionary<string, string>();
        (int, string, string) Fake(IReadOnlyList<string> args, string? stdin)
        {
            calls.Add((args, stdin));
            var target = args[args.ToList().IndexOf("target") + 1];
            switch (args[0])
            {
                case "store": kept[target] = stdin!; return (0, "", "");
                case "lookup": return kept.TryGetValue(target, out var s) ? (0, s, "") : (1, "", "");
                case "clear": kept.Remove(target); return (0, "", "");
                default: return (2, "", "bad");
            }
        }
        var store = new SecretToolStore(Fake);
        Assert.True(store.Available());
        Assert.Null(store.Get("paperwasp:forum.test:me"));
        store.Set("paperwasp:forum.test:me", "me", "pässwörd s3cret");
        Assert.Equal("pässwörd s3cret", store.Get("paperwasp:forum.test:me"));
        Assert.All(calls, c => Assert.DoesNotContain(c.Args, a => a.Contains("s3cret", StringComparison.Ordinal)));
        var st = calls.Single(c => c.Args[0] == "store");
        Assert.Equal(["store", "--label", "Paperwasp: paperwasp:forum.test:me", "application", "paperwasp", "target", "paperwasp:forum.test:me", "user", "me"], st.Args);
        Assert.True(store.Delete("paperwasp:forum.test:me"));
        Assert.False(store.Delete("paperwasp:forum.test:me"));
        // no secret-tool, or no keyring answering: not available
        Assert.False(new SecretToolStore((_, _) => throw new System.ComponentModel.Win32Exception(2)).Available());
        Assert.False(new SecretToolStore((_, _) => (1, "", "Cannot autolaunch D-Bus without X11 $DISPLAY")).Available());
    }

    [Fact]
    public void File_store_round_trips_and_is_written_readable_only_by_its_owner()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory("paperwasp-cred-").FullName, "sub", "credentials.json");
        var store = new FileCredentialStore(path);
        Assert.Null(store.Get("t"));
        store.Set("t", "me", "pw1");
        store.Set("u", "me", "pw2");
        Assert.Equal("pw1", store.Get("t"));
        Assert.Equal(new StoredCredential("me", "pw1"), store.GetCredential("t"));
        Assert.True(store.Delete("t"));
        Assert.Null(store.Get("t"));
        Assert.Null(store.GetCredential("t"));
        Assert.Equal("pw2", store.Get("u"));
        Assert.Equal(new StoredCredential("me", "pw2"), store.GetCredential("u"));
        if (OperatingSystem.IsWindows()) return;
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        Assert.Throws<UnauthorizedAccessException>(() => store.Get("u"));
    }

    [Fact]
    public void Auto_picks_credential_manager_on_windows_the_keyring_elsewhere_or_says_what_to_do()
    {
        Assert.Equal(SecretStores.Windows, SecretStores.Resolve("auto", isWindows: true, () => true));
        Assert.Equal(SecretStores.SecretService, SecretStores.Resolve("auto", isWindows: false, () => true));
        var e = Assert.Throws<Paperwasp.Config.ConfigError>(() => SecretStores.Resolve("auto", isWindows: false, () => false));
        Assert.Contains("store = \"file\"", e.Message);
        Assert.Equal(SecretStores.File, SecretStores.Resolve("file", isWindows: true, () => true));
        var cfg = Paperwasp.Config.AppConfig.Parse(TestKit.MinimalToml + "\n[credentials]\nstore = \"file\"\nfile = \"/tmp/x.json\"\n");
        Assert.Equal("/tmp/x.json", cfg.CredentialFilePath);
        Assert.IsType<FileCredentialStore>(SecretStores.Credentials(cfg));
        Assert.IsType<KeyCookieProtector>(SecretStores.Cookies(cfg, new MemoryCredentialStore()).Protector); // no DPAPI with a file store
        Assert.Throws<Paperwasp.Config.ConfigError>(() => Paperwasp.Config.AppConfig.Parse(TestKit.MinimalToml + "\n[credentials]\nstore = \"plaintext\"\n"));
    }

    [Fact]
    public void Credential_manager_round_trip_with_a_throwaway_target()
    {
        if (!OperatingSystem.IsWindows()) return;
        var store = new WindowsCredentialStore();
        var target = $"paperwasp-test:{Guid.NewGuid():N}";
        try
        {
            Assert.Null(store.Get(target));
            store.Set(target, "someone", "pässwörd with ünïcode");
            Assert.Equal("pässwörd with ünïcode", store.Get(target));
            Assert.Equal(new StoredCredential("someone", "pässwörd with ünïcode"), store.GetCredential(target));
        }
        finally
        {
            store.Delete(target);
        }
        Assert.Null(store.Get(target));
        Assert.False(store.Delete(target));
    }
}

public class GateTests
{
    private static (bool Ok, string Out) Run(string typed, bool redirected, string? env, bool standing)
    {
        var output = new StringWriter();
        var gate = new Gate(new StringReader(typed), output, redirected, _ => env, standing);
        return (gate.Confirm("Plan: board index", 1), output.ToString());
    }

    [Fact]
    public void Only_yes_typed_at_a_terminal_goes_ahead()
    {
        Assert.True(Run("yes\n", false, null, false).Ok);
        Assert.False(Run("y\n", false, null, false).Ok);
        Assert.False(Run("", false, null, false).Ok);
        Assert.Contains("1 request", Run("no\n", false, null, false).Out);
    }

    [Fact]
    public void Redirected_input_needs_env_and_standing_permission()
    {
        Assert.False(Run("yes\n", true, null, false).Ok);
        Assert.False(Run("yes\n", true, "yes", false).Ok);
        Assert.False(Run("yes\n", true, null, true).Ok);
        Assert.True(Run("", true, "yes", true).Ok);
    }
}

public class CredentialPromptTests
{
    private static IEnumerable<ConsoleKeyInfo> Keys(string text) =>
        text.Select(c => c == '\n'
            ? new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false)
            : c == '\b'
                ? new ConsoleKeyInfo('\b', ConsoleKey.Backspace, false, false, false)
                : new ConsoleKeyInfo(c, ConsoleKey.A, false, false, false));

    [Fact]
    public void Prompt_flushes_through_status_writer_masks_password_and_retries_mismatch()
    {
        var store = new MemoryCredentialStore();
        var rawOut = new StringWriter();
        var oldColor = Paperwasp.Cli.Menu.ColorConsole.Enabled;
        Paperwasp.Cli.Menu.ColorConsole.Enabled = false;
        try
        {
            using var statusOut = new Paperwasp.Cli.Menu.StatusWriter(rawOut);
            var queue = new Queue<ConsoleKeyInfo>(
                Keys("alix\bce\n")                      // username with backspace -> "alice"
                .Concat(Keys("wrong\n"))                // first password
                .Concat(Keys("other\n"))                // mismatch -> retries
                .Concat(Keys("s3cr3t\n"))               // retry password
                .Concat(Keys("s3cr3t\n")));             // confirm password

            var sawUsernamePromptBeforeFirstKey = false;
            var first = true;
            var code = Paperwasp.Cli.Commands.PromptCredentials(store, "paperwasp:forum.test", "", statusOut, () =>
            {
                if (first)
                {
                    first = false;
                    sawUsernamePromptBeforeFirstKey = rawOut.ToString().Contains("Username: ", StringComparison.Ordinal);
                }
                return queue.Dequeue();
            });

            Assert.Equal(0, code);
            Assert.True(sawUsernamePromptBeforeFirstKey);
            Assert.Equal(new StoredCredential("alice", "s3cr3t"), store.GetCredential("paperwasp:forum.test"));
            var output = rawOut.ToString();
            Assert.Contains("Password: *****", output);
            Assert.Contains("passwords did not match", output);
            Assert.DoesNotContain("s3cr3t", output);
        }
        finally { Paperwasp.Cli.Menu.ColorConsole.Enabled = oldColor; }
    }

    [Fact]
    public void Prompt_keeps_existing_username_on_enter_and_cancels_cleanly_on_escape()
    {
        var store = new MemoryCredentialStore();
        store.Set("paperwasp:forum.test", "alice", "oldpass");
        var rawOut = new StringWriter();
        var keys = new Queue<ConsoleKeyInfo>(
            Keys("\n")                                                                      // keep default "alice"
            .Concat([new ConsoleKeyInfo('\0', ConsoleKey.Escape, false, false, false)]));   // Esc on password

        var code = Paperwasp.Cli.Commands.PromptCredentials(store, "paperwasp:forum.test", "", rawOut, () => keys.Dequeue());
        Assert.Equal(1, code);
        Assert.Contains("Username [alice]: ", rawOut.ToString());
        Assert.Contains("Cancelled", rawOut.ToString());
        Assert.Equal(new StoredCredential("alice", "oldpass"), store.GetCredential("paperwasp:forum.test"));
    }
}

public class SettingsTests
{
    [Fact]
    public void Settings_show_and_set_update_any_type_preserve_comments_and_enforce_hard_limits()
    {
        using var dir = new TempDir();
        var cfgPath = dir.File("config.toml");
        File.WriteAllText(cfgPath, TestKit.MinimalToml + "\n[mirror]\nconnections = 2 # keep this comment\nlive = false\n");

        var o = new StringWriter();
        var e = new StringWriter();
        Assert.Equal(0, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "show", "mirror"], o, e));
        Assert.Contains("mirror.connections", o.ToString());
        Assert.Contains("mirror.live", o.ToString());

        // update int, bool, double, and list
        o = new StringWriter(); e = new StringWriter();
        Assert.Equal(0, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "set", "mirror.connections", "4"], o, e));
        Assert.Equal(0, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "set", "mirror.live", "true"], o, e));
        Assert.Equal(0, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "set", "pacing.min_delay", "2.5"], o, e));
        Assert.Equal(0, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "set", "forum.redirect_boards", "47, 48"], o, e));

        var saved = AppConfig.Load(cfgPath);
        Assert.Equal(4, saved.Mirror.Connections);
        Assert.True(saved.Mirror.Live);
        Assert.Equal(2.5, saved.Pacing.MinDelay);
        Assert.Equal([47L, 48L], saved.Forum.RedirectBoards);
        Assert.Contains("# keep this comment", File.ReadAllText(cfgPath));

        // hard limits refused and file left intact
        o = new StringWriter(); e = new StringWriter();
        Assert.Equal(1, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "set", "mirror.connections", "9"], o, e));
        Assert.Contains("hard cap", e.ToString());
        Assert.Equal(4, AppConfig.Load(cfgPath).Mirror.Connections);

        o = new StringWriter(); e = new StringWriter();
        Assert.Equal(1, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "set", "pacing.min_delay", "0.5"], o, e));
        Assert.Contains("hard floor", e.ToString());
        Assert.Equal(2.5, AppConfig.Load(cfgPath).Pacing.MinDelay);

        // unknown key rejected
        o = new StringWriter(); e = new StringWriter();
        Assert.Equal(2, Paperwasp.Cli.Commands.Run(["--config", cfgPath, "settings", "set", "mirror.bogus", "1"], o, e));
    }
}
