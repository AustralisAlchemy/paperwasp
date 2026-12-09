using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace Paperwasp.Net;

/// <summary>The seven response classes (brief §3.3).</summary>
public enum RClass { Valid, NotFound, Guest, Maintenance, Blocked, Transient, Unexpected }

public static class RClassNames
{
    public static string Name(this RClass c) => c switch
    {
        RClass.Valid => "valid",
        RClass.NotFound => "not_found",
        RClass.Guest => "guest",
        RClass.Maintenance => "maintenance",
        RClass.Blocked => "blocked",
        RClass.Transient => "transient",
        RClass.Unexpected => "unexpected",
        _ => throw new ArgumentOutOfRangeException(nameof(c)),
    };
}

public sealed record Classification(RClass Class, string Reason, long? MemberId, string? SessionVar, string? SessionId);

/// <summary>A structure check for one request's page: null when fine, else the problem.</summary>
public delegate string? StructureCheck(Request request, string body);

public static class Classifier
{
    private static readonly Regex MemberIdRx = new(@"\bvar smf_member_id = (\d+);", RegexOptions.Compiled);
    private static readonly Regex SessionVarRx = new(@"\bvar smf_session_var = ""([^""]*)"";", RegexOptions.Compiled);
    private static readonly Regex SessionIdRx = new(@"\bvar smf_session_id = ""([^""]*)"";", RegexOptions.Compiled);
    private static readonly Regex Challenge = new(
        @"(?i)(cf-chl|challenge-platform|cf_chl_opt|just a moment\.\.\.|attention required! \| cloudflare|g-recaptcha|h-captcha|hcaptcha\.com|turnstile|ddos[- ]protection|checking your browser|sucuri website firewall|access denied \| .* used cloudflare|mod_security|request rejected)",
        RegexOptions.Compiled);
    private static readonly Regex Scripts = new(@"(?is)<script\b.*?</script\s*>", RegexOptions.Compiled);
    private static readonly Regex Boxes = new(@"(?is)<div\s+class=""(?:errorbox|noticebox)[^""]*""[^>]*>", RegexOptions.Compiled);
    private static readonly Regex Tags = new(@"<[^>]*>", RegexOptions.Compiled);
    private static readonly Regex Ban = new(@"(?i)you are banned from using this forum|this ban is (?:set to expire|not set to expire)", RegexOptions.Compiled);
    private static readonly Regex Warning = new(@"(?i)you have been (?:warned|muted)|your account (?:has been|is) (?:suspended|banned)", RegexOptions.Compiled);

    public static long? MemberIdOf(string body) =>
        MemberIdRx.Match(body) is { Success: true } m ? long.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : null;

    public static bool IsRedirect(int status) => status is 301 or 302 or 303 or 307 or 308;

    /// <summary>A captcha, firewall or challenge page (brief §8.3 rule 2).</summary>
    public static bool IsChallenge(string body) => Challenge.IsMatch(body);

    /// <summary>
    /// The text of SMF's message boxes (fatal error, error and notice boxes), scripts removed. Ban and warning
    /// wording counts only here: every page's JavaScript carries a "banned_text" string (A-BAN-1).
    /// </summary>
    public static string MessageBoxes(string body)
    {
        var text = Scripts.Replace(body, " ");
        var parts = new List<string>();
        var fe = text.IndexOf("<div id=\"fatal_error\"", StringComparison.Ordinal);
        if (fe >= 0) parts.Add(text.Substring(fe, Math.Min(4000, text.Length - fe)));
        foreach (Match m in Boxes.Matches(text))
        {
            var start = m.Index + m.Length;
            parts.Add(text.Substring(start, Math.Min(2000, text.Length - start)));
        }
        return WebUtility.HtmlDecode(Tags.Replace(string.Join("\n", parts), " "));
    }

    public static Classification Classify(Request req, int status, IReadOnlyDictionary<string, string> headers, string body,
        long crawlMember, StructureCheck? check = null)
    {
        var memberMatch = MemberIdRx.Match(body);
        long? member = memberMatch.Success ? long.Parse(memberMatch.Groups[1].Value, CultureInfo.InvariantCulture) : null;
        var sv = SessionVarRx.Match(body) is { Success: true } a ? a.Groups[1].Value : null;
        var sid = SessionIdRx.Match(body) is { Success: true } b ? b.Groups[1].Value : null;
        Classification C(RClass c, string why) => new(c, why, member, sv, sid);

        // 1. status codes that decide on their own
        if (status == 0) return C(RClass.Transient, "no response");
        if (status == 503) return C(RClass.Maintenance, "503 maintenance or load protection");
        if (status >= 500) return C(RClass.Transient, $"server error {status}");
        if (status == 429) return C(RClass.Blocked, "429 too many requests");
        if (status == 406) return C(RClass.Blocked, "406 not acceptable (firewall?)");

        // 2. challenge pages
        if (member is null && Challenge.Match(body) is { Success: true } ch)
            return C(RClass.Blocked, $"challenge or firewall page ('{ch.Value}')");

        headers.TryGetValue("content-type", out var ctype);
        ctype ??= "";

        // 3-5. non-page kinds
        switch (req.Kind)
        {
            case Kind.Robots:
                return status switch
                {
                    200 => C(RClass.Valid, "robots.txt"),
                    404 or 410 => C(RClass.NotFound, $"robots.txt {status}"),
                    401 or 403 => C(RClass.Blocked, $"robots.txt {status}"),
                    _ => C(RClass.Unexpected, $"robots.txt status {status}"),
                };
            case Kind.Avatar:
                if (status == 304) return C(RClass.Valid, "not modified");
                if (status == 200 && ctype.StartsWith("image/", StringComparison.OrdinalIgnoreCase)) return C(RClass.Valid, "image");
                return status switch
                {
                    404 or 410 => C(RClass.NotFound, $"avatar {status}"),
                    401 or 403 => C(RClass.Blocked, $"avatar {status}"),
                    _ => C(RClass.Unexpected, $"avatar status {status} type '{ctype}'"),
                };
            case Kind.Feed:
                if (status == 200 && (ctype.Contains("xml", StringComparison.OrdinalIgnoreCase) || body.TrimStart().StartsWith("<?xml", StringComparison.Ordinal)))
                {
                    var problem = check?.Invoke(req, body);
                    return problem is null ? C(RClass.Valid, "feed") : C(RClass.Unexpected, problem);
                }
                if (status is 401 or 403 or 404)
                    return member is not null ? C(RClass.NotFound, $"feed {status}") : C(RClass.Blocked, $"feed {status} isn't an SMF page (firewall?)");
                return C(RClass.Unexpected, $"feed status {status}");
        }

        // 6. SMF pages
        if (member is null)
            return status is 401 or 403
                ? C(RClass.Blocked, $"{status} that isn't an SMF page (firewall?)")
                : C(RClass.Unexpected, $"status {status}, not an SMF page");
        var boxes = MessageBoxes(body);
        if (Ban.Match(boxes) is { Success: true }) return C(RClass.Blocked, "ban message");
        if (Warning.Match(boxes) is { Success: true }) return C(RClass.Blocked, "warning or suspension message");

        // 7. identity
        if (member == 0 && req.Kind is not (Kind.LoginPage or Kind.LoginPost)) return C(RClass.Guest, "guest page (session expired?)");
        if (member != 0 && member != crawlMember) return C(RClass.Blocked, $"page served to member {member}, not {crawlMember}");

        // 8. the rest
        if (status is 403 or 404) return C(RClass.NotFound, $"SMF {status}");
        if (status != 200) return C(RClass.Unexpected, $"status {status}");
        if (req.Kind != Kind.LoginPost && body.Contains("<div id=\"fatal_error\"", StringComparison.Ordinal))
            return C(RClass.Unexpected, "fatal error box with status 200");
        var issue = check?.Invoke(req, body);
        return issue is null ? C(RClass.Valid, "ok") : C(RClass.Unexpected, issue);
    }
}
