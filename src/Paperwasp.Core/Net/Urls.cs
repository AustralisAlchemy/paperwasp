using System.Globalization;
using System.Text.RegularExpressions;

namespace Paperwasp.Net;

public enum Kind { Robots, BoardIndex, Board, Topic, TopicMsg, Profile, MemberList, Avatar, Feed, LoginPage, LoginPost, LoginCheck }

public static class KindNames
{
    /// <summary>The name stored in the raw store and the work queue.</summary>
    public static string Name(this Kind k) => k switch
    {
        Kind.Robots => "robots",
        Kind.BoardIndex => "board_index",
        Kind.Board => "board",
        Kind.Topic => "topic",
        Kind.TopicMsg => "topic_msg",
        Kind.Profile => "profile",
        Kind.MemberList => "member_list",
        Kind.Avatar => "avatar",
        Kind.Feed => "feed",
        Kind.LoginPage => "login_page",
        Kind.LoginPost => "login_post",
        Kind.LoginCheck => "login_check",
        _ => throw new ArgumentOutOfRangeException(nameof(k)),
    };

    public static Kind Parse(string name) => Enum.GetValues<Kind>().First(k => k.Name() == name);

    /// <summary>Kinds whose responses are SMF HTML pages (carry smf_member_id).</summary>
    public static bool IsSmfPage(this Kind k) =>
        k is Kind.BoardIndex or Kind.Board or Kind.Topic or Kind.TopicMsg or Kind.Profile or Kind.MemberList
            or Kind.LoginPage or Kind.LoginPost or Kind.LoginCheck;
}

/// <summary>
/// A typed request. The static constructors are the only way to make one: the fetcher builds every URL
/// itself from these, never from a scraped link (brief §3.1).
/// </summary>
public sealed record Request
{
    public Kind Kind { get; }
    public long? Id { get; }
    public long? Start { get; }
    public long? Msg { get; }
    public string? Url { get; }

    private Request(Kind kind, long? id = null, long? start = null, long? msg = null, string? url = null)
    {
        Kind = kind; Id = id; Start = start; Msg = msg; Url = url;
    }

    public string Method => Kind == Kind.LoginPost ? "POST" : "GET";

    private static long Pos(long v, string what) => v > 0 && v <= 9_999_999_999 ? v : throw new ArgumentOutOfRangeException(what);
    private static long NonNeg(long v, string what) => v >= 0 && v <= 9_999_999_999 ? v : throw new ArgumentOutOfRangeException(what);

    public static Request Robots() => new(Kind.Robots);
    public static Request BoardIndex() => new(Kind.BoardIndex);
    public static Request Board(long id, long start = 0) => new(Kind.Board, Pos(id, nameof(id)), NonNeg(start, nameof(start)));
    public static Request Topic(long id, long start = 0) => new(Kind.Topic, Pos(id, nameof(id)), NonNeg(start, nameof(start)));
    public static Request TopicMsg(long id, long msg) => new(Kind.TopicMsg, Pos(id, nameof(id)), msg: Pos(msg, nameof(msg)));
    public static Request Profile(long member) => new(Kind.Profile, Pos(member, nameof(member)));
    public static Request MemberList(long start = 0) => new(Kind.MemberList, start: NonNeg(start, nameof(start)));
    public static Request Feed(long? board = null) => new(Kind.Feed, board is { } b ? Pos(b, nameof(board)) : null);
    public static Request LoginPage() => new(Kind.LoginPage);
    public static Request LoginPost() => new(Kind.LoginPost);
    public static Request LoginCheck(long member) => new(Kind.LoginCheck, Pos(member, nameof(member)));
    /// <summary>The URL is validated by <see cref="ForumUrls.UrlFor"/> (and so by the allowlist).</summary>
    public static Request Avatar(string absoluteUrl) => new(Kind.Avatar, url: absoluteUrl);

    public override string ToString() => Kind switch
    {
        Kind.Board or Kind.Topic => $"{Kind.Name()} {Id}.{Start}",
        Kind.TopicMsg => $"topic_msg {Id}.msg{Msg}",
        Kind.Profile or Kind.LoginCheck => $"{Kind.Name()} {Id}",
        Kind.MemberList => $"member_list start {Start}",
        Kind.Feed => Id is null ? "feed" : $"feed board {Id}",
        Kind.Avatar => $"avatar {Url}",
        _ => Kind.Name(),
    };
}

/// <summary>Canonical URLs for one forum (brief §8.1).</summary>
public sealed class ForumUrls
{
    private const string Id = "([1-9][0-9]{0,9})";
    private const string St = "(0|[1-9][0-9]{0,9})";
    private static readonly Regex AvatarFile = new(
        @"^[A-Za-z0-9_\-]+(/[A-Za-z0-9_\-]+)*(\.[A-Za-z0-9_\-]+)*\.(png|jpe?g|gif|webp|bmp)$", RegexOptions.Compiled);

    public string Base { get; }
    public string Origin { get; }
    public string Host { get; }
    /// <summary>The host without a leading "www.".</summary>
    public string BareHost { get; }
    /// <summary>The forum directory, e.g. "/talk/".</summary>
    public string ForumPath { get; }
    public string AvatarUploadPrefix { get; }
    public string AvatarGalleryPrefix { get; }

    private readonly (Kind Kind, Regex Rx)[] _patterns;

    public ForumUrls(string baseUrl)
    {
        var u = new Uri(baseUrl);
        Base = baseUrl;
        Host = u.Host.ToLowerInvariant();
        BareHost = Host.StartsWith("www.", StringComparison.Ordinal) ? Host[4..] : Host;
        Origin = $"{u.Scheme}://{Host}";
        ForumPath = u.AbsolutePath[..(u.AbsolutePath.LastIndexOf('/') + 1)];
        AvatarUploadPrefix = Origin + ForumPath + "custom_avatar/";
        AvatarGalleryPrefix = Origin + ForumPath + "avatars/";
        var b = Regex.Escape(Base);
        Regex R(string tail) => new("^" + tail + "$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
        _patterns =
        [
            (Kind.Robots, R(Regex.Escape(Origin) + "/robots\\.txt")),
            (Kind.BoardIndex, R(b)),
            (Kind.Board, R(b + "/board," + Id + "\\." + St + "\\.html")),
            (Kind.Topic, R(b + "/topic," + Id + "\\." + St + "\\.html")),
            (Kind.TopicMsg, R(b + "/topic," + Id + "\\.msg" + Id + "\\.html")),
            (Kind.Profile, R(b + "\\?action=profile;u=" + Id)),
            (Kind.MemberList, R(b + "\\?action=mlist;sort=real_name;start=" + St)),
            (Kind.Feed, R(b + "\\?action=\\.xml;type=smf;sa=recent;limit=255(?:;board=" + Id + ")?")),
            (Kind.LoginPage, R(b + "\\?action=login")),
            (Kind.LoginPost, R(b + "\\?action=login2")),
            (Kind.LoginCheck, R(b + "\\?action=login2;sa=check;member=" + Id)),
        ];
    }

    public string UrlFor(Request r) => r.Kind switch
    {
        Kind.Robots => Origin + "/robots.txt",
        Kind.BoardIndex => Base,
        Kind.Board => $"{Base}/board,{r.Id}.{r.Start}.html",
        Kind.Topic => $"{Base}/topic,{r.Id}.{r.Start}.html",
        Kind.TopicMsg => $"{Base}/topic,{r.Id}.msg{r.Msg}.html",
        Kind.Profile => $"{Base}?action=profile;u={r.Id}",
        Kind.MemberList => $"{Base}?action=mlist;sort=real_name;start={r.Start}",
        Kind.Feed => $"{Base}?action=.xml;type=smf;sa=recent;limit=255" + (r.Id is { } bd ? $";board={bd}" : ""),
        Kind.LoginPage => Base + "?action=login",
        Kind.LoginPost => Base + "?action=login2",
        Kind.LoginCheck => $"{Base}?action=login2;sa=check;member={r.Id}",
        Kind.Avatar => IsAllowedAvatarUrl(r.Url) ? r.Url! : throw new Refused("avatar URL not on an allowed path", r.Url ?? ""),
        _ => throw new ArgumentOutOfRangeException(nameof(r)),
    };

    public bool IsAllowedAvatarUrl(string? url)
    {
        if (url is null || url.Contains('?') || url.Contains('#') || url.Contains('%') || url.Contains("..", StringComparison.Ordinal)) return false;
        string? rest = null;
        if (url.StartsWith(AvatarUploadPrefix, StringComparison.Ordinal)) rest = url[AvatarUploadPrefix.Length..];
        else if (url.StartsWith(AvatarGalleryPrefix, StringComparison.Ordinal)) rest = url[AvatarGalleryPrefix.Length..];
        return rest is not null && AvatarFile.IsMatch(rest);
    }

    /// <summary>A request only if the URL is exactly canonical.</summary>
    public Request? ParseCanonical(string url)
    {
        if (IsAllowedAvatarUrl(url)) return Request.Avatar(url);
        foreach (var (kind, rx) in _patterns)
        {
            var m = rx.Match(url);
            if (!m.Success) continue;
            long G(int i) => long.Parse(m.Groups[i].Value, CultureInfo.InvariantCulture);
            Request req;
            try
            {
                req = kind switch
                {
                    Kind.Robots => Request.Robots(),
                    Kind.BoardIndex => Request.BoardIndex(),
                    Kind.Board => Request.Board(G(1), G(2)),
                    Kind.Topic => Request.Topic(G(1), G(2)),
                    Kind.TopicMsg => Request.TopicMsg(G(1), G(2)),
                    Kind.Profile => Request.Profile(G(1)),
                    Kind.MemberList => Request.MemberList(G(1)),
                    Kind.Feed => Request.Feed(m.Groups[1].Success ? G(1) : null),
                    Kind.LoginPage => Request.LoginPage(),
                    Kind.LoginPost => Request.LoginPost(),
                    Kind.LoginCheck => Request.LoginCheck(G(1)),
                    _ => throw new InvalidOperationException(),
                };
            }
            catch (ArgumentOutOfRangeException) { return null; }
            return UrlFor(req) == url ? req : null;
        }
        return null;
    }

    private static readonly Regex AbsoluteUrl = new(@"^(?i:https?)://([^/?#:]+)(:\d*)?([/?#].*)?$", RegexOptions.Compiled);

    /// <summary>
    /// A path starting with "/" gets the origin; other relative forms are refused (""); an absolute URL on
    /// this host or its bare/www form, http or https, no port, gets the origin; anything else is unchanged.
    /// </summary>
    public string NormaliseRedirect(string location)
    {
        location = location.Trim();
        if (location.Length == 0) return "";
        if (location.StartsWith('/') && !location.StartsWith("//", StringComparison.Ordinal)) return Origin + location;
        var m = AbsoluteUrl.Match(location);
        if (!m.Success) return location.Contains("://", StringComparison.Ordinal) ? location : "";
        var host = m.Groups[1].Value.ToLowerInvariant();
        if (m.Groups[2].Success) return location;
        if (host != Host && host != BareHost && host != "www." + BareHost) return location;
        var rest = m.Groups[3].Success ? m.Groups[3].Value : "/";
        return Origin + rest;
    }
}
