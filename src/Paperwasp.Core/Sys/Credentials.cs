using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Paperwasp.Net;

namespace Paperwasp;

/// <summary>A stored username and password pair.</summary>
public sealed record StoredCredential(
    [property: JsonPropertyName("username")] string Username,
    [property: JsonPropertyName("password")] string Password);

/// <summary>
/// Where the forum username and password live (and, off Windows, the key for the saved cookies).
/// Implementations: Windows Credential Manager, the Secret Service keyring (Linux), a 0600 file; chosen by SecretStores.
/// </summary>
public interface ICredentialStore
{
    /// <summary>For messages, e.g. "Windows Credential Manager".</summary>
    string Name { get; }
    string? Get(string target);
    StoredCredential? GetCredential(string target);
    void Set(string target, string userName, string secret);
    bool Delete(string target);
}

/// <summary>Windows Credential Manager (generic credential, persisted for this user on this machine).</summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class WindowsCredentialStore : ICredentialStore
{
    public string Name => "Windows Credential Manager";

    private const int CredTypeGeneric = 1;
    private const int CredPersistLocalMachine = 2;
    private const int ErrorNotFound = 1168;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public int Flags;
        public int Type;
        public string TargetName;
        public string? Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public string? TargetAlias;
        public string? UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, int type, int flags, out IntPtr credential);

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite(ref Credential credential, int flags);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDelete(string target, int type, int flags);

    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern void CredFree(IntPtr buffer);

    public string? Get(string target) => GetCredential(target)?.Password;

    public StoredCredential? GetCredential(string target)
    {
        if (!CredRead(target, CredTypeGeneric, 0, out var ptr))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ErrorNotFound) return null;
            throw new Win32Exception(err, "Credential Manager read failed");
        }
        try
        {
            var cred = Marshal.PtrToStructure<Credential>(ptr);
            var password = cred.CredentialBlobSize == 0 || cred.CredentialBlob == IntPtr.Zero
                ? ""
                : Marshal.PtrToStringUni(cred.CredentialBlob, cred.CredentialBlobSize / 2);
            return new StoredCredential(cred.UserName ?? "", password);
        }
        finally { CredFree(ptr); }
    }

    public void Set(string target, string userName, string secret)
    {
        var bytes = Encoding.Unicode.GetBytes(secret);
        var blob = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, blob, bytes.Length);
            var cred = new Credential
            {
                Type = CredTypeGeneric, TargetName = target, CredentialBlobSize = bytes.Length, CredentialBlob = blob,
                Persist = CredPersistLocalMachine, UserName = userName, Comment = "Paperwasp forum login",
            };
            if (!CredWrite(ref cred, 0)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Credential Manager write failed");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            Marshal.FreeHGlobal(blob);
        }
    }

    public bool Delete(string target)
    {
        if (CredDelete(target, CredTypeGeneric, 0)) return true;
        var err = Marshal.GetLastWin32Error();
        if (err == ErrorNotFound) return false;
        throw new Win32Exception(err, "Credential Manager delete failed");
    }
}

/// <summary>
/// The saved cookie jar, always encrypted (never plain text, never in the project): DPAPI on Windows, AES-GCM with a
/// key in the password store elsewhere (SecretStores.Cookies picks). The file itself is created readable only by you.
/// </summary>
public sealed class CookieStore(string path, ICookieProtector protector)
{
    public string Path { get; } = path;
    public bool Exists => File.Exists(Path);
    public ICookieProtector Protector { get; } = protector;

    public void Save(CookieJar jar)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
        var data = Protector.Protect(Encoding.UTF8.GetBytes(jar.ToJson()));
        var tmp = Path + ".tmp";
        if (OperatingSystem.IsWindows()) File.WriteAllBytes(tmp, data);
        else
        {
            using var fs = new FileStream(tmp, new FileStreamOptions
            {
                Mode = FileMode.Create, Access = FileAccess.Write, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            });
            fs.Write(data);
        }
        File.Move(tmp, Path, overwrite: true);
    }

    /// <summary>Loads the saved jar; false when there is none or it can't be decrypted (other user or key, damaged).</summary>
    public bool TryLoad(CookieJar jar, DateTimeOffset now)
    {
        if (!Exists) return false;
        try
        {
            var json = Encoding.UTF8.GetString(Protector.Unprotect(File.ReadAllBytes(Path)));
            jar.LoadJson(json, now);
            return true;
        }
        catch (Exception e) when (e is CryptographicException or System.Text.Json.JsonException or FormatException)
        {
            return false;
        }
    }

    public bool Delete()
    {
        if (!Exists) return false;
        File.Delete(Path);
        return true;
    }
}
