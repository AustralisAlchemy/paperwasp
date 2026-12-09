using System.Globalization;
using System.Net;
using AngleSharp.Html.Dom;
using AngleSharp.Html.Parser;
using Paperwasp.Config;
using Paperwasp.Sys;

namespace Paperwasp.Net;

/// <summary>Logs in like a browser and keeps the session alive (brief §8.6, §4.4).</summary>
public sealed class Login
{
    public static readonly TimeSpan ReloginInterval = TimeSpan.FromMinutes(5);

    private readonly AppConfig _cfg;
    private readonly Fetcher _f;
    private readonly ICredentialStore _creds;
    private readonly CookieStore? _cookieStore;
    private readonly IClock _clock;
    private readonly Log _log;
    private DateTimeOffset? _lastLogin;
    private int _failures;

    public Login(AppConfig cfg, Fetcher fetcher, ICredentialStore creds, CookieStore? cookieStore, Log log, IClock? clock = null)
    {
        _cfg = cfg; _f = fetcher; _creds = creds; _cookieStore = cookieStore; _log = log;
        _clock = clock ?? SystemClock.Instance;
    }

    public int LoginsPerformed { get; private set; }

    /// <summary>
    /// Makes sure the session works: an empty jar logs in straight away; otherwise one board-index request
    /// checks it (valid → done, guest → log in, anything else → stop). Returns the board index result.
    /// </summary>
    public FetchResult Ensure()
    {
        if (_f.Jar.Count == 0)
        {
            _log.Info("no saved session: logging in");
            return DoLogin();
        }
        var r = _f.Fetch(Request.BoardIndex());
        switch (r.Class)
        {
            case RClass.Valid:
                _log.Info($"saved session works (member {r.MemberId}; cookies {_f.Jar.Describe()})");
                return r;
            case RClass.Guest:
                _log.Info("saved session has expired: logging in again");
                _f.Jar.Clear();
                return DoLogin();
            default:
                throw new LoginError($"session check failed: {r.Reason}", r);
        }
    }

    /// <summary>
    /// After a guest page mid-run: at most one login per 5 minutes; an expiry sooner than that after the last
    /// login counts as a failure, as does a failed re-login; two failures in a row stop the run.
    /// </summary>
    public void ReloginAfterExpiry()
    {
        var now = _clock.UtcNow;
        if (_lastLogin is { } t && now - t < ReloginInterval)
        {
            Fail("the session expired less than 5 minutes after logging in");
            _clock.Sleep(t + ReloginInterval - now, _f.Cancel);
        }
        else
        {
            _failures = 0;
        }
        while (true)
        {
            _f.Jar.Clear();
            try { DoLogin(); return; }
            catch (LoginError e)
            {
                Fail(e.Message);
                _clock.Sleep(ReloginInterval, _f.Cancel);
            }
        }
    }

    private void Fail(string why)
    {
        _failures++;
        _log.Warn($"re-login problem {_failures}/2: {why}");
        if (_failures >= 2) throw new LoginError($"two re-login failures in a row; stopping ({why})");
    }

    private FetchResult DoLogin()
    {
        _lastLogin = _clock.UtcNow;
        var cred = _creds.GetCredential(_cfg.CredentialTarget)
            ?? throw new CredentialError("no credentials stored: run `paperwasp credentials set` in your own terminal");
        var username = cred.Username.Length > 0 ? cred.Username : _cfg.Forum.Username;
        if (username.Length == 0 || cred.Password.Length == 0)
            throw new CredentialError("incomplete credentials stored (username or password missing): run `paperwasp credentials set` in your own terminal");
        var password = cred.Password;
        _f.Secrets.Add(password);

        var wasEmpty = _f.Jar.Count == 0;
        var page = _f.Fetch(Request.LoginPage());
        RequireLoginPage(page);
        if (wasEmpty && _f.Jar.Count > 0)
        {
            // A-LOGIN-5: SMF doesn't save a session for a request that carried no cookies, so the first form
            // is tied to an unsaved session. Load it again, now with the cookie.
            _log.Info("first visit had no cookies: loading the login page again");
            page = _f.Fetch(Request.LoginPage());
            RequireLoginPage(page);
        }
        if (page.MemberId == _cfg.Forum.MemberId)
        {
            var bi = _f.Fetch(Request.BoardIndex());
            if (bi.Class == RClass.Valid) return Succeeded(bi, username);
            throw new LoginError($"already logged in, but the board index check failed: {bi.Reason}", bi);
        }

        var form = BuildForm(page.Text, username, password);
        var r = _f.Fetch(Request.LoginPost(), form);

        if (r.RefusedLocation is { } loc)
        {
            if (loc.Contains("action=reminder", StringComparison.OrdinalIgnoreCase))
                throw new CredentialError("SMF sent the login to password recovery: too many failed logins. Check the password; wait before trying again.", r);
            if (loc.Contains("logintfa", StringComparison.OrdinalIgnoreCase))
                throw new LoginError("the account asks for two-factor authentication, which this tool doesn't support", r);
            if (loc.Contains("action=logout", StringComparison.OrdinalIgnoreCase))
                throw new Maintenance("logged out straight after login: the forum is probably in maintenance", r);
            throw new LoginError($"login redirected somewhere unexpected: {loc}", r);
        }
        if (r.Request.Kind == Kind.LoginPost)
        {
            var text = r.Text;
            if (text.Contains("Password incorrect", StringComparison.OrdinalIgnoreCase)
                || text.Contains("That username does not exist", StringComparison.OrdinalIgnoreCase))
                throw new CredentialError("SMF says the username or password is wrong. Not retried: fix it with `paperwasp credentials set`.", r);
            if (text.Contains("out of login chances", StringComparison.OrdinalIgnoreCase)
                || text.Contains("login attempts threshold", StringComparison.OrdinalIgnoreCase))
                throw new CredentialError("SMF says the login attempts threshold was reached; wait before trying again", r);
            var boxes = Classifier.MessageBoxes(text).Trim();
            boxes = System.Text.RegularExpressions.Regex.Replace(boxes, @"\s+", " ");
            boxes = _log.Redactor.Redact(boxes);
            if (boxes.Length > 300) boxes = boxes[..300];
            throw new LoginError($"login failed (status {r.Status}): {(boxes.Length > 0 ? boxes : r.Reason)}", r);
        }
        if (r.Request.Kind != Kind.BoardIndex || r.Class != RClass.Valid || r.MemberId != _cfg.Forum.MemberId)
            throw new LoginError($"login did not end on the board index as member {_cfg.Forum.MemberId}: {r.Request} {r.Reason}", r);
        return Succeeded(r, username);
    }

    private void RequireLoginPage(FetchResult page)
    {
        if (page.Class != RClass.Valid) throw new LoginError($"login page: {page.Reason}", page);
    }

    private FetchResult Succeeded(FetchResult boardIndex, string username)
    {
        LoginsPerformed++;
        _lastLogin = _clock.UtcNow;
        var text = boardIndex.Text;
        if (!text.Contains(username, StringComparison.OrdinalIgnoreCase)
            && (_cfg.Forum.DisplayName.Length == 0 || !text.Contains(_cfg.Forum.DisplayName, StringComparison.OrdinalIgnoreCase)))
            _log.Warn($"neither the login username nor '{_cfg.Forum.DisplayName}' appears on the board index (A-LOGIN-3)");
        _log.Info($"logged in as member {boardIndex.MemberId}; cookies {_f.Jar.Describe()}");
        _cookieStore?.Save(_f.Jar);
        return boardIndex;
    }

    /// <summary>The login form's fields as a browser would send them (brief §8.6 step 2).</summary>
    internal List<KeyValuePair<string, string>> BuildForm(string html, string username, string password)
    {
        var doc = new HtmlParser().ParseDocument(html);
        if (doc.QuerySelector("form#frmTfa") is not null)
            throw new LoginError("the forum asks for two-factor authentication, which this tool doesn't support");
        if (doc.QuerySelector("form#frmLogin") is not IHtmlFormElement form)
            throw new LoginError("no login form (form#frmLogin) on the login page");
        var action = WebUtility.HtmlDecode(form.GetAttribute("action") ?? "");
        var expected = _f.Policy.Urls.UrlFor(Request.LoginPost());
        if (_f.Policy.Urls.NormaliseRedirect(action) != expected)
            throw new LoginError($"the login form posts somewhere unexpected: {action}");
        var onsubmit = form.GetAttribute("onsubmit") ?? "";
        if (onsubmit.Contains("hash", StringComparison.OrdinalIgnoreCase) || onsubmit.Contains("sha1", StringComparison.OrdinalIgnoreCase))
            throw new LoginError("the login form hashes the password in JavaScript; the tool can't log in without a browser");

        var fields = new List<KeyValuePair<string, string>>();
        var sawUser = false;
        var sawPass = false;
        foreach (var el in form.QuerySelectorAll("input, select"))
        {
            var name = el.GetAttribute("name");
            if (string.IsNullOrEmpty(name)) continue;
            if (el is IHtmlSelectElement sel)
            {
                var options = sel.Options.Select(o => o.Value).ToList();
                string value;
                if (name == "cookielength")
                    value = options.Select(v => long.TryParse(v, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) ? (long?)n : null)
                        .Where(n => n is not null).Max()?.ToString(CultureInfo.InvariantCulture) ?? options.FirstOrDefault() ?? "";
                else
                    value = sel.Options.FirstOrDefault(o => o.IsSelected)?.Value ?? options.FirstOrDefault() ?? "";
                fields.Add(new(name, value));
                continue;
            }
            var type = (el.GetAttribute("type") ?? "text").ToLowerInvariant();
            var val = el.GetAttribute("value") ?? "";
            switch (type)
            {
                case "hidden":
                    _f.Secrets.Add(name);
                    _f.Secrets.Add(val);
                    fields.Add(new(name, val));
                    break;
                case "checkbox":
                    if (el.HasAttribute("checked")) fields.Add(new(name, val.Length > 0 ? val : "on"));
                    break;
                case "submit" or "button" or "image" or "reset":
                    break;
                default:
                    if (name == "user") { fields.Add(new(name, username)); sawUser = true; }
                    else if (name == "passwrd") { fields.Add(new(name, password)); sawPass = true; }
                    else fields.Add(new(name, val));
                    break;
            }
        }
        if (!sawUser || !sawPass) throw new LoginError("the login form lacks the user or passwrd field");
        return fields;
    }
}
