using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Paperwasp.Config;

namespace Paperwasp;

/// <summary>
/// The Linux (and BSD) desktop keyring through the Secret Service API (GNOME Keyring, KWallet, KeePassXC), via the
/// <c>secret-tool</c> program from libsecret (package <c>libsecret-tools</c> on Debian/Ubuntu, <c>libsecret</c> on
/// Fedora/Arch). The secret is passed on standard input only, never on a command line.
/// </summary>
public sealed class SecretToolStore(SecretToolStore.Runner? run = null) : ICredentialStore
{
    /// <summary>Runs secret-tool with these arguments and standard input; returns exit code and standard output.</summary>
    public delegate (int Code, string Stdout, string Stderr) Runner(IReadOnlyList<string> args, string? stdin);

    private readonly Runner _run = run ?? Run;

    public string Name => "the Secret Service keyring (secret-tool)";

    private static string[] Attrs(string target) => ["application", "paperwasp", "target", target];

    public string? Get(string target)
    {
        var (code, stdout, _) = _run(["lookup", .. Attrs(target)], null);
        return code == 0 ? stdout.TrimEnd('\n') : null; // 1 = not found
    }

    public StoredCredential? GetCredential(string target)
    {
        var (code, stdout, _) = _run(["search", .. Attrs(target)], null);
        if (code == 0 && stdout.Length > 0)
        {
            string? user = null, secret = null;
            foreach (var rawLine in stdout.Split('\n'))
            {
                var line = rawLine.TrimEnd('\r');
                if (line.StartsWith("attribute.user = ", StringComparison.Ordinal)) user = line["attribute.user = ".Length..];
                else if (line.StartsWith("secret = ", StringComparison.Ordinal)) secret = line["secret = ".Length..];
            }
            if (secret is not null) return new StoredCredential(user ?? "", secret);
        }
        return Get(target) is { } pw ? new StoredCredential("", pw) : null;
    }

    public void Set(string target, string userName, string secret)
    {
        var (code, _, stderr) = _run(["store", "--label", $"Paperwasp: {target}", .. Attrs(target), "user", userName], secret);
        if (code != 0) throw new InvalidOperationException($"secret-tool store failed ({code}): {stderr.Trim()}");
    }

    public bool Delete(string target)
    {
        var had = Get(target) is not null;
        _run(["clear", .. Attrs(target)], null);
        return had;
    }

    /// <summary>True when secret-tool exists and a keyring answers (a lookup that finds nothing still exits 1, not 127).</summary>
    public bool Available()
    {
        try
        {
            var (code, _, stderr) = _run(["lookup", "application", "paperwasp", "target", "paperwasp-probe"], null);
            return code is 0 or 1 && !stderr.Contains("Cannot autolaunch", StringComparison.OrdinalIgnoreCase)
                                  && !stderr.Contains("not provided by any", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { return false; }
    }

    private static (int, string, string) Run(IReadOnlyList<string> args, string? stdin)
    {
        var psi = new ProcessStartInfo("secret-tool")
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("secret-tool could not be started");
        if (stdin is not null) p.StandardInput.Write(stdin);
        p.StandardInput.Close();
        var outTask = p.StandardOutput.ReadToEndAsync();
        var errTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(30_000)) { p.Kill(); throw new InvalidOperationException("secret-tool did not answer within 30 s (keyring locked?)"); }
        return (p.ExitCode, outTask.Result, errTask.Result);
    }
}

/// <summary>
/// A JSON file of secrets that only its owner can read (mode 0600), like ~/.pgpass or ~/.netrc: for machines without
/// a keyring (servers, cron). Not encrypted: protected by file permissions only, so the tool refuses to use it when
/// group or others may read or write it. On Windows the file sits in the user's own profile (per-user ACL).
/// </summary>
public sealed class FileCredentialStore(string path) : ICredentialStore
{
    public string Path { get; } = path;
    public string Name => $"the file {Path} (readable only by you)";

    private Dictionary<string, StoredCredential> Load()
    {
        if (!File.Exists(Path)) return new(StringComparer.Ordinal);
        CheckPermissions(Path);
        var raw = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(Path));
        var items = new Dictionary<string, StoredCredential>(StringComparer.Ordinal);
        if (raw is null) return items;
        foreach (var (k, v) in raw)
        {
            if (v.ValueKind == JsonValueKind.String)
                items[k] = new StoredCredential("", v.GetString() ?? "");
            else if (v.ValueKind == JsonValueKind.Object)
            {
                var user = v.TryGetProperty("username", out var u) && u.ValueKind == JsonValueKind.String ? u.GetString() ?? "" : "";
                var pass = v.TryGetProperty("password", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() ?? "" : "";
                items[k] = new StoredCredential(user, pass);
            }
        }
        return items;
    }

    public static void CheckPermissions(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        var mode = File.GetUnixFileMode(path);
        const UnixFileMode open = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                                  | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((mode & open) != 0)
            throw new UnauthorizedAccessException($"{path} can be read or changed by other users: run `chmod 600 {path}` (the tool refuses to use it until then)");
    }

    private void Save(Dictionary<string, StoredCredential> items)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Path))!);
        var tmp = Path + ".tmp";
        var json = JsonSerializer.Serialize(items, new JsonSerializerOptions { WriteIndented = true });
        if (OperatingSystem.IsWindows()) File.WriteAllText(tmp, json);
        else
        {
            using var fs = new FileStream(tmp, new FileStreamOptions
            {
                Mode = FileMode.Create, Access = FileAccess.Write, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            });
            using var w = new StreamWriter(fs, new UTF8Encoding(false));
            w.Write(json);
        }
        File.Move(tmp, Path, overwrite: true);
    }

    public string? Get(string target) => Load().GetValueOrDefault(target)?.Password;

    public StoredCredential? GetCredential(string target) => Load().GetValueOrDefault(target);

    public void Set(string target, string userName, string secret)
    {
        var items = Load();
        items[target] = new StoredCredential(userName, secret);
        Save(items);
    }

    public bool Delete(string target)
    {
        var items = Load();
        if (!items.Remove(target)) return false;
        Save(items);
        return true;
    }
}

/// <summary>How the saved cookie jar is encrypted at rest.</summary>
public interface ICookieProtector
{
    byte[] Protect(byte[] plain);
    /// <summary>Throws CryptographicException when the data can't be decrypted (other user or key, damaged).</summary>
    byte[] Unprotect(byte[] data);
}

/// <summary>Windows DPAPI, current user only.</summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiCookieProtector : ICookieProtector
{
    private static readonly byte[] Entropy = "paperwasp-cookies-v1"u8.ToArray();
    public byte[] Protect(byte[] plain) => ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
    public byte[] Unprotect(byte[] data) => ProtectedData.Unprotect(data, Entropy, DataProtectionScope.CurrentUser);
}

/// <summary>
/// AES-256-GCM with a random key kept in the credential store (created on first use): where DPAPI doesn't exist.
/// File layout: "VCK1" + 12-byte nonce + 16-byte tag + ciphertext.
/// </summary>
public sealed class KeyCookieProtector(ICredentialStore store, string keyTarget) : ICookieProtector
{
    private static readonly byte[] Magic = "VCK1"u8.ToArray();

    private byte[] Key(bool create)
    {
        if (store.Get(keyTarget) is { Length: > 0 } b64) return Convert.FromBase64String(b64);
        if (!create) throw new CryptographicException("no cookie key in the credential store");
        var key = RandomNumberGenerator.GetBytes(32);
        store.Set(keyTarget, "cookie-key", Convert.ToBase64String(key));
        return key;
    }

    public byte[] Protect(byte[] plain)
    {
        var key = Key(create: true);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, plain, cipher, tag, Magic);
        CryptographicOperations.ZeroMemory(key);
        return [.. Magic, .. nonce, .. tag, .. cipher];
    }

    public byte[] Unprotect(byte[] data)
    {
        if (data.Length < 32 || !data.AsSpan(0, 4).SequenceEqual(Magic)) throw new CryptographicException("not a Paperwasp cookie file");
        var key = Key(create: false);
        var plain = new byte[data.Length - 32];
        using (var aes = new AesGcm(key, 16)) aes.Decrypt(data.AsSpan(4, 12), data.AsSpan(32), data.AsSpan(16, 16), plain, Magic);
        CryptographicOperations.ZeroMemory(key);
        return plain;
    }
}

/// <summary>Chooses the credential store and cookie protection from <c>[credentials] store</c> and the OS.</summary>
public static class SecretStores
{
    public const string Auto = "auto", Windows = "windows", SecretService = "secret-service", File = "file";
    public static readonly string[] Kinds = [Auto, Windows, SecretService, File];

    /// <summary>The store actually used for "auto": Windows → Credential Manager; elsewhere the keyring if it answers.</summary>
    public static string Resolve(string configured, bool isWindows, Func<bool> keyringAvailable)
    {
        if (configured != Auto) return configured;
        if (isWindows) return Windows;
        if (keyringAvailable()) return SecretService;
        throw new ConfigError("no keyring found for the password: install secret-tool (package libsecret-tools or libsecret) with a running " +
                              "keyring (GNOME Keyring, KWallet), or set [credentials] store = \"file\" in config.toml");
    }

    public static ICredentialStore Credentials(AppConfig cfg, SecretToolStore.Runner? run = null)
    {
        var tool = new SecretToolStore(run);
        return Resolve(cfg.Credentials.Store, OperatingSystem.IsWindows(), tool.Available) switch
        {
            Windows when OperatingSystem.IsWindows() => new WindowsCredentialStore(),
            Windows => throw new ConfigError("[credentials] store = \"windows\" works on Windows only"),
            SecretService => tool,
            File => new FileCredentialStore(cfg.CredentialFilePath),
            var s => throw new ConfigError($"unknown [credentials] store \"{s}\""),
        };
    }

    /// <summary>The saved-session store: DPAPI with Credential Manager on Windows, else AES with a key in the password store.</summary>
    public static CookieStore Cookies(AppConfig cfg, ICredentialStore? store = null)
    {
        if (OperatingSystem.IsWindows() && (cfg.Credentials.Store is Auto or Windows))
            return new CookieStore(cfg.CookieFilePath, new DpapiCookieProtector());
        store ??= Credentials(cfg);
        return new CookieStore(cfg.CookieFilePath, new KeyCookieProtector(store, cfg.CredentialTarget + ":cookie-key"));
    }
}
