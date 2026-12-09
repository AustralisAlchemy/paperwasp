using System.Text.RegularExpressions;
using Paperwasp.Config;

namespace Paperwasp.Net;

/// <summary>What the allowlist permits right now (brief §8.2).</summary>
public sealed class AllowlistPolicy
{
    private readonly object _gate = new();
    private readonly HashSet<string> _sessionValues = new(StringComparer.Ordinal);
    private readonly HashSet<long> _redirectBoards;

    public ForumUrls Urls { get; }
    public int PostsPerPage { get; }
    public int TopicsPerPage { get; }
    public int MembersPerPage { get; }
    public long CrawlMember { get; }
    /// <summary>Sync mode (and recon's pasted URLs) may request topic,T.msgM.</summary>
    public bool AllowTopicMsg { get; set; }
    public bool FeedEnabled { get; set; } = true;
    public bool RobotsEnabled { get; }

    public AllowlistPolicy(AppConfig config)
    {
        Urls = new ForumUrls(config.Forum.BaseUrl);
        PostsPerPage = config.Forum.PostsPerPage;
        TopicsPerPage = config.Forum.TopicsPerPage;
        MembersPerPage = config.Forum.MembersPerPage;
        CrawlMember = config.Forum.MemberId;
        RobotsEnabled = config.Http.ReadRobotsTxt;
        _redirectBoards = [.. config.Forum.RedirectBoards];
    }

    /// <summary>Every session var/id ever seen: a URL carrying one is refused.</summary>
    public void RegisterSessionValue(string? v)
    {
        if (v is null || v.Length < 4) return;
        lock (_gate) _sessionValues.Add(v);
    }

    public void AddRedirectBoard(long id) { lock (_gate) _redirectBoards.Add(id); }
    public bool IsRedirectBoard(long id) { lock (_gate) return _redirectBoards.Contains(id); }
    internal string[] SessionValues() { lock (_gate) return [.. _sessionValues]; }
}

public static class Allowlist
{
    public static readonly IReadOnlySet<string> ForbiddenActions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "logout", "markasread", "post", "post2", "quotefast", "like", "likes", "notify", "notifyboard", "notifytopic",
        "quickmod", "quickmod2", "lock", "sticky", "removetopic2", "deletemsg", "movetopic", "movetopic2", "splittopics",
        "mergetopics", "reporttm", "pm", "vote", "emailuser", "sendtopic", "admin", "moderate", "theme", "who",
        "logintfa", "reminder", "activate", "dlattach", "search", "search2", "unread", "unreadreplies", "recent",
        "stats", "printpage", "keepalive", "helpadmin", "requestmembers", "suggest", "verificationcode", "xmlhttp",
        "jsoption", "jsmodify", "announce", "restoretopic", "trackip", "viewquery",
    };

    private static readonly Regex Action = new(@"[?;&]action=([^;&#]*)", RegexOptions.Compiled);
    private static readonly Regex Forbidden = new(
        @"(?i)(sesc=|phpsessid|proxy\.php|cron\.php|dlattach|logout|markasread|[;?&/]all\b|\.new\b|prev_next|topicseen|boardseen|[;?&]sort=(?!real_name;start=)|[;?&]desc\b)",
        RegexOptions.Compiled);

    /// <summary>Returns the typed request the URL stands for, or throws <see cref="Refused"/>.</summary>
    public static Request Check(AllowlistPolicy p, string url, string method)
    {
        if (string.IsNullOrEmpty(url) || url.IndexOfAny([' ', '\t', '\r', '\n', '\\', '#']) >= 0)
            throw new Refused("malformed", url);
        foreach (var s in p.SessionValues())
            if (url.Contains(s, StringComparison.Ordinal)) throw new Refused("carries the session", url);
        foreach (Match m in Action.Matches(url))
            if (ForbiddenActions.Contains(m.Groups[1].Value)) throw new Refused($"forbidden action '{m.Groups[1].Value}'", url);
        var f = Forbidden.Match(url);
        if (f.Success) throw new Refused($"forbidden pattern '{f.Value}'", url);
        var req = p.Urls.ParseCanonical(url) ?? throw new Refused("not a canonical URL", url);
        if (!string.Equals(req.Method, method, StringComparison.Ordinal)) throw new Refused($"method {method} not allowed for {req.Kind.Name()}", url);
        switch (req.Kind)
        {
            case Kind.Robots when !p.RobotsEnabled:
                throw new Refused("robots.txt reading is off", url);
            case Kind.Board when req.Start!.Value % p.TopicsPerPage != 0:
                throw new Refused("board start not aligned to topics per page", url);
            case Kind.Board when p.IsRedirectBoard(req.Id!.Value):
                throw new Refused("redirect board (requesting it adds a click)", url);
            case Kind.Topic when req.Start!.Value % p.PostsPerPage != 0:
                throw new Refused("topic start not aligned to posts per page", url);
            case Kind.TopicMsg when !p.AllowTopicMsg:
                throw new Refused("topic msg lookups only in sync mode", url);
            case Kind.MemberList when req.Start!.Value % p.MembersPerPage != 0:
                throw new Refused("member list start not aligned", url);
            case Kind.Feed when !p.FeedEnabled:
                throw new Refused("feed disabled", url);
            case Kind.LoginCheck when req.Id != p.CrawlMember:
                throw new Refused("login check for another member", url);
        }
        return req;
    }

    /// <summary>
    /// The redirect target to follow, or null (the response is then class 7 with the location noted).
    /// Accepts only: the same request (scheme/host normalisation), login POST → check, check → board index,
    /// topic or topic msg → topic page 1 (moved stubs).
    /// </summary>
    public static Request? RedirectTarget(AllowlistPolicy p, Request source, string? location)
    {
        if (location is null) return null;
        var url = p.Urls.NormaliseRedirect(location);
        if (url.Length == 0) return null;
        Request target;
        try { target = Check(p, url, "GET"); }
        catch (Refused) { return null; }
        if (target == source && source.Method == "GET") return target;
        return (source.Kind, target.Kind) switch
        {
            (Kind.LoginPost, Kind.LoginCheck) => target,
            (Kind.LoginCheck, Kind.BoardIndex) => target,
            (Kind.Topic or Kind.TopicMsg, Kind.Topic) when target.Start == 0 => target,
            _ => null,
        };
    }
}
