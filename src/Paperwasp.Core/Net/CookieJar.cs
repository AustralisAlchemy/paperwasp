using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Paperwasp.Net;

public sealed record StoredCookie
{
    public required string Name { get; init; }
    public required string Value { get; init; }
    /// <summary>Lower-case, no leading dot.</summary>
    public required string Domain { get; init; }
    /// <summary>True when the response gave no Domain attribute: sent to that exact host only.</summary>
    public bool HostOnly { get; init; }
    public string Path { get; init; } = "/";
    public bool Secure { get; init; }
    public bool HttpOnly { get; init; }
    public DateTimeOffset? Expires { get; init; }
}

/// <summary>A small RFC 6265 cookie jar: domain matching (".example.org" reaches "www."), path, Secure, expiry.</summary>
public sealed class CookieJar
{
    private readonly List<StoredCookie> _cookies = [];
    public Action<StoredCookie>? OnStored { get; set; }

    public int Count => _cookies.Count;
    public IReadOnlyList<StoredCookie> All => _cookies;

    public void Clear() => _cookies.Clear();

    public void SetFromResponse(Uri requestUri, IEnumerable<string> setCookieHeaders, DateTimeOffset now)
    {
        foreach (var h in setCookieHeaders) SetOne(requestUri, h, now);
        RemoveExpired(now);
    }

    private void SetOne(Uri uri, string header, DateTimeOffset now)
    {
        var parts = header.Split(';');
        var nv = parts[0];
        var eq = nv.IndexOf('=');
        if (eq <= 0) return;
        var name = nv[..eq].Trim();
        var value = nv[(eq + 1)..].Trim();
        if (name.Length == 0) return;
        var host = uri.Host.ToLowerInvariant();
        string? domain = null;
        string? path = null;
        bool secure = false, httpOnly = false;
        DateTimeOffset? expires = null;
        double? maxAge = null;
        foreach (var raw in parts.Skip(1))
        {
            var a = raw.Trim();
            var ai = a.IndexOf('=');
            var key = (ai < 0 ? a : a[..ai]).Trim().ToLowerInvariant();
            var val = ai < 0 ? "" : a[(ai + 1)..].Trim();
            switch (key)
            {
                case "domain": domain = val.TrimStart('.').ToLowerInvariant(); break;
                case "path": path = val.StartsWith('/') ? val : null; break;
                case "secure": secure = true; break;
                case "httponly": httpOnly = true; break;
                case "expires": expires = ParseDate(val); break;
                case "max-age":
                    if (long.TryParse(val, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var ma)) maxAge = ma;
                    break;
            }
        }
        var hostOnly = string.IsNullOrEmpty(domain);
        if (!hostOnly && !DomainMatches(host, domain!)) return; // a cookie for another site: ignore
        if (maxAge is { } m) expires = m <= 0 ? DateTimeOffset.MinValue : now.AddSeconds(m);
        path ??= DefaultPath(uri.AbsolutePath);
        var cookie = new StoredCookie
        {
            Name = name, Value = value, Domain = hostOnly ? host : domain!, HostOnly = hostOnly, Path = path,
            Secure = secure, HttpOnly = httpOnly, Expires = expires,
        };
        _cookies.RemoveAll(c => c.Name == name && c.Domain == cookie.Domain && c.Path == cookie.Path);
        if (expires is { } e && e <= now) return; // deletion
        _cookies.Add(cookie);
        OnStored?.Invoke(cookie);
    }

    private static DateTimeOffset? ParseDate(string s)
    {
        string[] formats = ["r", "ddd, dd-MMM-yyyy HH:mm:ss 'GMT'", "ddd, dd MMM yyyy HH:mm:ss 'GMT'", "dddd, dd-MMM-yy HH:mm:ss 'GMT'", "ddd MMM d HH:mm:ss yyyy"];
        return DateTimeOffset.TryParseExact(s, formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AllowWhiteSpaces, out var d) ? d : null;
    }

    private static string DefaultPath(string requestPath)
    {
        var i = requestPath.LastIndexOf('/');
        return i <= 0 ? "/" : requestPath[..i];
    }

    public static bool DomainMatches(string host, string domain) =>
        host == domain || (host.EndsWith("." + domain, StringComparison.Ordinal) && !IsIp(host));

    private static bool IsIp(string host) => System.Net.IPAddress.TryParse(host, out _);

    private static bool PathMatches(string requestPath, string cookiePath) =>
        requestPath == cookiePath
        || (requestPath.StartsWith(cookiePath, StringComparison.Ordinal)
            && (cookiePath.EndsWith('/') || requestPath[cookiePath.Length] == '/'));

    private void RemoveExpired(DateTimeOffset now) => _cookies.RemoveAll(c => c.Expires is { } e && e <= now);

    /// <summary>The Cookie header for a request, or null when no cookie applies.</summary>
    public string? HeaderFor(Uri uri, DateTimeOffset now)
    {
        RemoveExpired(now);
        var host = uri.Host.ToLowerInvariant();
        var path = uri.AbsolutePath.Length == 0 ? "/" : uri.AbsolutePath;
        var https = uri.Scheme == Uri.UriSchemeHttps;
        var matching = _cookies
            .Where(c => (c.HostOnly ? host == c.Domain : DomainMatches(host, c.Domain)) && PathMatches(path, c.Path) && (!c.Secure || https))
            .OrderByDescending(c => c.Path.Length)
            .Select(c => $"{c.Name}={c.Value}")
            .ToList();
        return matching.Count == 0 ? null : string.Join("; ", matching);
    }

    private static readonly JsonSerializerOptions JsonOpts = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public string ToJson() => JsonSerializer.Serialize(_cookies, JsonOpts);

    public void LoadJson(string json, DateTimeOffset now)
    {
        _cookies.Clear();
        _cookies.AddRange(JsonSerializer.Deserialize<List<StoredCookie>>(json, JsonOpts) ?? []);
        RemoveExpired(now);
        foreach (var c in _cookies) OnStored?.Invoke(c);
    }

    /// <summary>"name=fingerprint" for each cookie: safe to log.</summary>
    public string Describe() => _cookies.Count == 0
        ? "(empty)"
        : string.Join(", ", _cookies.Select(c => $"{c.Name}={Sys.Fingerprint.Of(c.Value)}"));
}
