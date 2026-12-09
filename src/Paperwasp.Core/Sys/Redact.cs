using System.Text;
using System.Text.RegularExpressions;

namespace Paperwasp.Sys;

/// <summary>Known secret values (session var and id, hidden-field names and values, cookie values, the password).</summary>
public sealed class SecretRegistry
{
    public const int MinLength = 4;
    private readonly object _gate = new();
    private string[] _byLength = [];
    private readonly HashSet<string> _values = new(StringComparer.Ordinal);

    public void Add(string? value)
    {
        if (value is null || value.Length < MinLength) return;
        lock (_gate)
        {
            if (_values.Add(value)) _byLength = _values.OrderByDescending(v => v.Length).ThenBy(v => v, StringComparer.Ordinal).ToArray();
        }
    }

    /// <summary>Longest first, so a value containing another is replaced whole.</summary>
    public IReadOnlyList<string> LongestFirst { get { lock (_gate) return _byLength; } }
}

/// <summary>Redacts every log record: registry values plus broad patterns (brief §8.7).</summary>
public sealed class LogRedactor(SecretRegistry secrets)
{
    public const string Mask = "[REDACTED]";

    private static readonly Regex[] Patterns =
    [
        new(@"(?i)(PHPSESSID=)[^;&\s""']+", RegexOptions.Compiled),
        new(@"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+", RegexOptions.Compiled),
        // "passw(or)?d" from the brief, widened to SMF's own field name "passwrd".
        new(@"(?i)(passw(?:or|r)?d\w*\s*[:=]\s*)[^\s<>""']+", RegexOptions.Compiled),
        new(@"(?i)(<input\b[^>]*\btype=""hidden""[^>]*\bvalue="")[^""]*", RegexOptions.Compiled),
        new(@"([;?&][a-z][a-z0-9]{5,15}=)[0-9a-f]{32}\b", RegexOptions.Compiled),
        new(@"(?i)(sesc=)[^;&\s""']+", RegexOptions.Compiled),
        new(@"(var smf_session_id = "")[^""]*", RegexOptions.Compiled),
        new(@"(var smf_session_var = "")[^""]*", RegexOptions.Compiled),
    ];

    public SecretRegistry Secrets { get; } = secrets;

    public string Redact(string text)
    {
        foreach (var v in Secrets.LongestFirst) text = text.Replace(v, Mask, StringComparison.Ordinal);
        foreach (var p in Patterns) text = p.Replace(text, "$1" + Mask);
        return text;
    }
}

/// <summary>
/// Narrower redaction for stored pages (D35: the cookie/password patterns would destroy post text).
/// Works on a Latin-1 view of the bytes, so any input (even invalid UTF-8) round-trips byte-exactly.
/// </summary>
public sealed class PageRedactor(SecretRegistry secrets)
{
    private static readonly Regex[] Patterns =
    [
        new(@"(?i)(PHPSESSID=)[^;&\s""']+", RegexOptions.Compiled),
        new(@"([;?&][a-z][a-z0-9]{5,15}=)[0-9a-f]{32}\b", RegexOptions.Compiled),
        new(@"(?i)(sesc=)[^;&\s""']+", RegexOptions.Compiled),
        new(@"(var smf_session_id = "")[^""]*", RegexOptions.Compiled),
        new(@"(var smf_session_var = "")[^""]*", RegexOptions.Compiled),
        new(@"(?i)(<input\b[^>]*\btype=""hidden""[^>]*\bvalue="")[^""]*", RegexOptions.Compiled),
    ];

    public string RedactText(string latin1View)
    {
        foreach (var v in secrets.LongestFirst)
        {
            var asLatin1 = Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(v));
            latin1View = latin1View.Replace(asLatin1, LogRedactor.Mask, StringComparison.Ordinal);
        }
        foreach (var p in Patterns) latin1View = p.Replace(latin1View, "$1" + LogRedactor.Mask);
        return latin1View;
    }

    public (byte[] Bytes, bool Changed) Redact(byte[] body)
    {
        var view = Encoding.Latin1.GetString(body);
        var red = RedactText(view);
        if (string.Equals(view, red, StringComparison.Ordinal)) return (body, false);
        return (Encoding.Latin1.GetBytes(red), true);
    }
}

/// <summary>6 hex characters of SHA-256: enough to tell values apart in logs, useless as the value.</summary>
public static class Fingerprint
{
    public static string Of(string value) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..6];
}
