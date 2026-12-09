using System.Globalization;
using System.Text.RegularExpressions;
using Paperwasp.Config;
using Paperwasp.Net;

namespace Paperwasp.Mirror;

/// <summary>
/// The mirror's own allowlist (brief §8.17, Py-D48): static files on the forum's host under the forum's Themes/,
/// Smileys/, avatars/ and custom_avatar/ folders (or an extra_paths entry), with no query (SMF's "?smf217_..." cache
/// busters are dropped), no "..", "//" or "%", plain segments and a known static-file extension, never .php;
/// full-size attachments exactly {base}?action=dlattach;attach=N for ids known from stored pages (never thumbnails
/// or ;image); and the exact extra_urls. Everything else is refused before any request.
/// </summary>
public sealed class MirrorAllowlist
{
    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
        { "css", "js", "png", "gif", "jpg", "jpeg", "svg", "webp", "bmp", "ico", "woff", "woff2", "ttf", "otf", "eot" };
    private static readonly Regex Segment = new(@"^[A-Za-z0-9_\-][A-Za-z0-9_\-.]*$", RegexOptions.Compiled);
    private static readonly Regex CacheBuster = new(@"^\?smf[A-Za-z0-9_.\-]*$", RegexOptions.Compiled);
    private static readonly Regex Attach = new(@"[?;&]action=dlattach;(?:topic=[\d.]+;)?attach=(\d+)", RegexOptions.Compiled);

    private readonly ForumUrls _urls;
    private readonly string[] _dirs;
    private readonly HashSet<string> _extraPaths;
    private readonly HashSet<string> _extraUrls;
    private readonly IReadOnlySet<long> _attachments;

    public MirrorAllowlist(AppConfig cfg, IReadOnlySet<long> knownAttachments)
    {
        _urls = new ForumUrls(cfg.Forum.BaseUrl);
        var fp = _urls.ForumPath; // "/talk/"
        _dirs = [fp + "Themes/", fp + "Smileys/", fp + "avatars/", fp + "custom_avatar/"];
        _extraPaths = new HashSet<string>(cfg.Mirror.ExtraPaths, StringComparer.Ordinal);
        _extraUrls = new HashSet<string>(cfg.Mirror.ExtraUrls, StringComparer.Ordinal);
        _attachments = knownAttachments;
    }

    public ForumUrls Urls => _urls;

    public string AttachmentUrl(long id) => _urls.Base + "?action=dlattach;attach=" + id.ToString(CultureInfo.InvariantCulture);

    /// <summary>The attachment id an href points at (any dlattach form on the forum), else null.</summary>
    public long? AttachmentId(string? href) =>
        href is not null && OnForum(href) && Attach.Match(href) is { Success: true } m ? long.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : null;

    public bool OnForum(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme is "http" or "https" && u.IsDefaultPort && u.UserInfo.Length == 0
        && (u.Host.Equals(_urls.Host, StringComparison.OrdinalIgnoreCase) || u.Host.Equals(_urls.BareHost, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The canonical URL to download for a file reference (absolute, or relative to <paramref name="baseUrl"/>), or null
    /// when the mirror may not fetch it. Attachments go through <see cref="AttachmentUrl"/> instead.
    /// </summary>
    public string? Normalise(string reference, string? baseUrl = null)
    {
        if (string.IsNullOrWhiteSpace(reference)) return null;
        reference = reference.Trim();
        if (_extraUrls.Contains(reference)) return reference;
        Uri? u;
        if (!Uri.TryCreate(reference, UriKind.Absolute, out u) || u.Scheme is not ("http" or "https"))
        {
            if (baseUrl is null || reference.StartsWith("data:", StringComparison.OrdinalIgnoreCase) || reference.StartsWith('#')) return null;
            if (!Uri.TryCreate(new Uri(baseUrl), reference, out u)) return null;
        }
        if (_extraUrls.Contains(u.OriginalString)) return u.OriginalString;
        if (!OnForum(u.ToString())) return null;
        var raw = u.GetComponents(UriComponents.Path | UriComponents.KeepDelimiter, UriFormat.UriEscaped);
        var query = u.Query;
        if (query.Length > 0 && !CacheBuster.IsMatch(query)) return null;
        var path = "/" + raw.TrimStart('/');
        if (path.Contains("//", StringComparison.Ordinal) || path.Contains("..", StringComparison.Ordinal) || path.Contains('%')) return null;
        if (!_extraPaths.Contains(path) && !_dirs.Any(d => path.StartsWith(d, StringComparison.Ordinal))) return null;
        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0 || segments.Any(s => !Segment.IsMatch(s))) return null;
        var ext = Path.GetExtension(segments[^1]).TrimStart('.');
        if (!Extensions.Contains(ext)) return null;
        return _urls.Origin + path;
    }

    /// <summary>Throws <see cref="Refused"/> unless the URL is exactly one the mirror may request.</summary>
    public void Check(string url)
    {
        if (url.IndexOfAny([' ', '\t', '\r', '\n', '\\', '#']) >= 0) throw new Refused("malformed", url);
        if (_extraUrls.Contains(url)) return;
        if (url.StartsWith(_urls.Base + "?action=dlattach;attach=", StringComparison.Ordinal))
        {
            var rest = url[(_urls.Base + "?action=dlattach;attach=").Length..];
            if (rest.Length is > 0 and <= 10 && rest.All(char.IsAsciiDigit) && rest[0] != '0'
                && _attachments.Contains(long.Parse(rest, CultureInfo.InvariantCulture)))
                return;
            throw new Refused("not a known attachment", url);
        }
        if (Normalise(url) != url) throw new Refused("not a static file the mirror may fetch", url);
    }

    /// <summary>Where a downloaded file lives in the mirror folder (forward slashes): its server path, or _ext/host/path.</summary>
    public string LocalPath(string url)
    {
        var u = new Uri(url);
        if (OnForum(url)) return u.AbsolutePath.TrimStart('/');
        return "_ext/" + u.Host + "/" + u.AbsolutePath.TrimStart('/');
    }
}
