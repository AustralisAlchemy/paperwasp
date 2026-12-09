using System.Net;
using System.Text;

namespace Paperwasp.Tests;

/// <summary>
/// A synthetic SMF 2.1.7 forum served from memory (no sockets). Logs in like the real one (incl. the
/// cookieless-session quirk, A-LOGIN-5), and lets tests inject any response for any URL.
/// </summary>
public sealed class FakeForum : HttpMessageHandler
{
    public const string Base = TestKit.Base;
    public const string Origin = "https://www.forum.test";
    public const string Username = "testuser";
    public const string Password = "correct-horse-battery";
    public const long MemberId = 7482;

    public sealed record Seen(string Method, string Url, string? Cookie, string? Form);

    private sealed class Session
    {
        public required string Id { get; init; }
        public bool Saved { get; set; }
        public string Var { get; init; } = "";
        public string Token { get; init; } = "";
        public string TokenVar { get; init; } = "";
    }

    private readonly FakeClock _clock;
    private readonly Dictionary<string, Session> _sessions = [];
    private readonly HashSet<string> _loginTokens = [];
    private int _n;

    public List<Seen> Requests { get; } = [];
    /// <summary>First chance at every request; return null to fall through.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?>? Intercept { get; set; }
    /// <summary>Responses for exact URLs.</summary>
    public Dictionary<string, Func<HttpRequestMessage, HttpResponseMessage>> Routes { get; } = new(StringComparer.Ordinal);

    public bool TwoFactor { get; set; }
    public bool MaintenanceLogout { get; set; }
    public int FailedLogins { get; set; }
    public int Logins { get; private set; }

    public FakeForum(FakeClock clock) { _clock = clock; }

    /// <summary>Invalidates every login cookie: pages turn into guest pages.</summary>
    public void ExpireLogins() => _loginTokens.Clear();

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        Task.FromResult(Send(request, ct));

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken ct)
    {
        var url = request.RequestUri!.OriginalString;
        var cookie = request.Headers.TryGetValues("Cookie", out var cv) ? string.Join("; ", cv) : null;
        var form = request.Content?.ReadAsStringAsync(ct).GetAwaiter().GetResult();
        Requests.Add(new Seen(request.Method.Method, url, cookie, form));
        var resp = Intercept?.Invoke(request)
                   ?? (Routes.TryGetValue(url, out var route) ? route(request) : Builtin(request, url, cookie, form));
        resp.Headers.Date ??= _clock.UtcNow;
        resp.RequestMessage = request;
        return resp;
    }

    // ---- built-in SMF behaviour -------------------------------------------------------------------------

    private static Dictionary<string, string> Cookies(string? header) =>
        (header ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
            .GroupBy(p => p[0]).ToDictionary(g => g.Key, g => g.First()[1]);

    private string Next() => (++_n).ToString("x4");

    private HttpResponseMessage Builtin(HttpRequestMessage request, string url, string? cookieHeader, string? form)
    {
        var cookies = Cookies(cookieHeader);
        var loggedIn = cookies.TryGetValue("SMFCookie11", out var tok) && _loginTokens.Contains(tok);
        var setCookies = new List<string>();

        // PHP sessions: a request with no cookies at all gets a session that is never saved (SMF's
        // Session.php: if (empty($_COOKIE)) return true;).
        Session session;
        if (cookies.TryGetValue("PHPSESSID", out var sid) && _sessions.TryGetValue(sid, out var known))
        {
            session = known;
            session.Saved = true;
        }
        else
        {
            var id = sid ?? ("sess" + Next()).PadRight(32, '0');
            session = NewSession(id);
            session.Saved = cookies.Count > 0;
            _sessions[id] = session;
            if (sid is null) setCookies.Add($"PHPSESSID={id}; path=/; domain=.forum.test");
        }
        var member = loggedIn ? MemberId : 0;

        HttpResponseMessage R(HttpResponseMessage m)
        {
            foreach (var c in setCookies) m.Headers.TryAddWithoutValidation("Set-Cookie", c);
            return m;
        }

        if (url == Base + "?action=login" && request.Method == HttpMethod.Get)
            return R(Html(200, Page(member, session, LoginForm(session, error: null))));

        if (url == Base + "?action=login2" && request.Method == HttpMethod.Post)
        {
            var fields = (form ?? "").Split('&').Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
                .ToDictionary(p => WebUtility.UrlDecode(p[0]), p => WebUtility.UrlDecode(p[1]));
            var tokenOk = session.Saved && fields.GetValueOrDefault(session.Var) == session.Id
                                        && fields.GetValueOrDefault(session.TokenVar) == session.Token;
            if (!tokenOk)
                return R(Html(403, Page(0, session, FatalError("Session verification failed. Please try logging out and back in again, and then try again."))));
            if (fields.GetValueOrDefault("user") != Username || fields.GetValueOrDefault("passwrd") != Password)
            {
                FailedLogins++;
                if (FailedLogins >= 3) return R(Redirect(Base + "?action=reminder"));
                return R(Html(200, Page(0, session, LoginForm(session, error: "Password incorrect"))));
            }
            if (fields.GetValueOrDefault("cookielength") != "3153600")
                return R(Html(200, Page(0, session, LoginForm(session, error: "test forum: expected the longest cookie length"))));
            if (TwoFactor) return R(Redirect(Base + "?action=logintfa"));
            var token = "%5B7482%2C%22" + Next() + "abcdef0123456789%22%5D";
            _loginTokens.Add(token);
            Logins++;
            FailedLogins = 0;
            // PHP regenerates the session id at login.
            var fresh = NewSession(("sess" + Next()).PadRight(32, '1'));
            fresh.Saved = true;
            _sessions[fresh.Id] = fresh;
            setCookies.Add($"SMFCookie11={token}; expires=Fri, 06-Dec-2032 00:00:00 GMT; Max-Age=189216000; path=/; domain=.forum.test; secure; HttpOnly; SameSite=Lax");
            setCookies.Add($"PHPSESSID={fresh.Id}; path=/; domain=.forum.test");
            if (MaintenanceLogout) return R(Redirect($"{Base}?action=logout;{fresh.Var}={fresh.Id}"));
            return R(Redirect($"{Base}?action=login2;sa=check;member={MemberId}"));
        }

        if (url == $"{Base}?action=login2;sa=check;member={MemberId}")
            return R(Redirect(Base));

        if (url == Base)
            return R(Html(200, Page(member, session, BoardIndex(loggedIn))));

        // Feed and forum pages: synthetic SMF pages for a member (see SmfPages), a guest page otherwise.
        if (loggedIn && Synthetic(url) is { } content)
            return content.StartsWith("<?xml", StringComparison.Ordinal)
                ? R(Html(200, content, "text/xml; charset=UTF-8"))
                : R(Html(200, Page(member, session, content)));
        return R(Html(200, Page(member, session, $"<div id=\"content_section\"><p>page {WebUtility.HtmlEncode(url)}</p></div>")));
    }

    private Session NewSession(string id) => new()
    {
        Id = id,
        Var = "a" + Next() + "bcde",
        TokenVar = "t" + Next() + "wxyz",
        Token = "tok" + Next() + "0123456789abcdef0123456789",
    };

    // ---- synthetic pages, after Themes/default templates --------------------------------------------------

    public static string Page(long member, string sessionVar, string sessionId, string content, string name = "Tester") =>
        "<!DOCTYPE html>\n<html lang=\"en-US\"><head><meta charset=\"UTF-8\"><title>Test Forum</title>\n<script>\n" +
        $"\tvar smf_member_id = {member};\n\tvar smf_session_id = \"{sessionId}\";\n\tvar smf_session_var = \"{sessionVar}\";\n" +
        $"\tvar banned_text = 'Sorry {name}, you are banned from using this forum!';\n</script>\n</head><body>\n" +
        content +
        "\n<div id=\"footer\"><ul><li class=\"copyright\"><a href=\"https://www.simplemachines.org/about/smf/license.php\" title=\"License\" target=\"_blank\" rel=\"noopener\">SMF 2.1.7 &copy; 2023</a>, <a href=\"https://www.simplemachines.org\" title=\"Simple Machines\" target=\"_blank\" rel=\"noopener\">Simple Machines</a></li></ul></div>\n</body></html>";

    private static string Page(long member, Session s, string content) => Page(member, s.Var, s.Id, content);

    public static string FatalError(string message) =>
        $"<div id=\"fatal_error\"><div class=\"cat_bar\"><h3 class=\"catbg\">An error has occurred!</h3></div><div class=\"windowbg\"><div class=\"padding\">{message}</div></div></div>";

    private static string LoginForm(Session s, string? error) =>
        "<div class=\"login\"><div class=\"cat_bar\"><h3 class=\"catbg\">Log in</h3></div>" +
        (error is null ? "" : $"<div class=\"errorbox\">{error}</div>") +
        $"<form class=\"login\" action=\"{Base}?action=login2\" name=\"frmLogin\" id=\"frmLogin\" method=\"post\" accept-charset=\"UTF-8\">" +
        "<div class=\"roundframe\"><dl><dt>Username:</dt><dd><input type=\"text\" id=\"user\" name=\"user\" size=\"20\" value=\"\" required></dd>" +
        "<dt>Password:</dt><dd><input type=\"password\" id=\"passwrd\" name=\"passwrd\" value=\"\" size=\"20\" required></dd></dl>" +
        "<dl><dt>Time to stay logged in:</dt><dd><select name=\"cookielength\" id=\"cookielength\">" +
        "<option value=\"3600\">1 Hour</option><option value=\"86400\">1 Day</option><option value=\"604800\">1 Week</option>" +
        "<option value=\"2629743\">1 Month</option><option value=\"3153600\" selected>Forever</option></select></dd></dl>" +
        "<p><input type=\"submit\" value=\"Log in\" class=\"button\"></p>" +
        $"<input type=\"hidden\" name=\"{s.Var}\" value=\"{s.Id}\"><input type=\"hidden\" name=\"{s.TokenVar}\" value=\"{s.Token}\">" +
        "</div></form></div>";

    private static string BoardIndex(bool loggedIn) =>
        (loggedIn ? "<ul class=\"floatleft welcome\"><li>Hey, <strong>Tester</strong></li></ul>" : "<p>Welcome, Guest</p>") +
        SmfPages.BoardIndexContent([
            (1, "General", [
                new SmfPages.Brd(1, "News", Posts: 1234, Topics: 56, Desc: "The <b>news</b>") { Mods = [(5, "Someone")] },
                new SmfPages.Brd(3, "Chemistry", Posts: 2257, Topics: 269) { Children = [new SmfPages.Child(25, "Child", 10, 40)] },
            ]),
            (2, "Archives", [new SmfPages.Brd(47, "Elsewhere", Redirect: true, Clicks: 129001)]),
        ]);

    private static readonly Paperwasp.Net.ForumUrls Urls = new(Base);

    /// <summary>
    /// The synthetic page for a canonical URL: a board page with 3 topics; a topic of 3 posts (msg ids T*100+1..3;
    /// a topic,T.msgM request serves page 1); a profile; member list page 1 of 3; the feed. Null for anything else.
    /// </summary>
    private static string? Synthetic(string url)
    {
        if (Urls.ParseCanonical(url) is not { } req) return null;
        switch (req.Kind)
        {
            case Paperwasp.Net.Kind.Board:
                var b = req.Id!.Value;
                return SmfPages.BoardPage(b, $"Board {b}", Enumerable.Range(1, 3).Select(i => new SmfPages.Tpc(b * 1000 + i, (b * 1000 + i) * 100 + 1, (b * 1000 + i) * 100 + 3, $"Topic {i}") { Replies = 2 }),
                    framed: false);
            case Paperwasp.Net.Kind.Topic or Paperwasp.Net.Kind.TopicMsg:
                var t = req.Id!.Value;
                return SmfPages.TopicPage(t, $"Topic {t}", [t * 100 + 1, t * 100 + 2, t * 100 + 3], framed: false);
            case Paperwasp.Net.Kind.Profile:
                return SmfPages.Profile(req.Id!.Value, framed: false);
            case Paperwasp.Net.Kind.MemberList when req.Start == 0:
                return SmfPages.MemberList([(5, "Alice", "Member", "2020-01-02", 12), (7, "Bob", "", "2021-03-04", 0)], framed: false);
            case Paperwasp.Net.Kind.Feed:
                return SmfPages.Feed([(54230231, 369, 3, 5, "2026-12-05 10:00:00"), (54230230, 369, 3, 0, "2026-12-04 09:00:00")]);
            default:
                return null;
        }
    }

    // ---- response helpers ----------------------------------------------------------------------------

    public static HttpResponseMessage Html(int status, string body, string contentType = "text/html; charset=UTF-8")
    {
        var m = new HttpResponseMessage((HttpStatusCode)status) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body)) };
        m.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        return m;
    }

    public static HttpResponseMessage Redirect(string location, int status = 302)
    {
        var m = new HttpResponseMessage((HttpStatusCode)status) { Content = new ByteArrayContent([]) };
        m.Headers.TryAddWithoutValidation("Location", location);
        return m;
    }

    /// <summary>A content page served to the crawl member.</summary>
    public static HttpResponseMessage MemberPage(string content = "<p>ok</p>", int status = 200, long member = MemberId) =>
        Html(status, Page(member, "abcdefghi", "0123456789abcdef0123456789abcdef", content));
}
