using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Crawl;

public sealed record PastedUrl(string Input, Request? Request, string? Refusal);

public sealed record ReconOutcome(Request Request, string Url, int Status, string Class, string Reason, long? RawId);

/// <summary>
/// recon (brief §8.21): the board index (as the session check), pages the owner pasted (each becomes a typed
/// request or is refused; topic,T.msgM allowed; anchors dropped; ".new" refused) and the feed.
/// </summary>
public static class Recon
{
    /// <summary>Turns a pasted URL into a typed request, or says why not. Never requests anything.</summary>
    public static PastedUrl Parse(AllowlistPolicy policy, string input)
    {
        var s = input.Trim();
        var hash = s.IndexOf('#');
        if (hash >= 0) s = s[..hash];
        if (s.Length == 0) return new PastedUrl(input, null, "empty");
        var url = policy.Urls.NormaliseRedirect(s);
        if (url.Length == 0) return new PastedUrl(input, null, "not an absolute URL");
        var before = policy.AllowTopicMsg;
        policy.AllowTopicMsg = true; // recon's pasted URLs may be topic,T.msgM (Py-D37)
        try
        {
            var req = Allowlist.Check(policy, url, "GET");
            return req.Kind is Kind.LoginPage or Kind.LoginPost or Kind.LoginCheck or Kind.Robots
                ? new PastedUrl(input, null, $"{req.Kind.Name()} isn't a recon page")
                : new PastedUrl(input, req, null);
        }
        catch (Refused e) { return new PastedUrl(input, null, e.Reason); }
        finally { policy.AllowTopicMsg = before; }
    }

    public static List<Request> Plan(IEnumerable<Request> pasted, bool feed)
    {
        var list = new List<Request> { Request.BoardIndex() };
        foreach (var r in pasted) if (!list.Contains(r)) list.Add(r);
        if (feed) list.Add(Request.Feed());
        return list;
    }

    /// <summary>
    /// Runs the plan. The board index comes from the session check (Login.Ensure). A guest page mid-way means
    /// one re-login and one refetch. Transient pages that the fetcher gave up on are reported, not retried.
    /// </summary>
    public static List<ReconOutcome> Run(RunContext ctx, IReadOnlyList<Request> pasted, bool feed)
    {
        var f = ctx.Fetcher;
        var outcomes = new List<ReconOutcome>();
        f.LoadRobots();
        var bi = ctx.Login.Ensure();
        outcomes.Add(Outcome(ctx, bi));
        f.Policy.AllowTopicMsg = true;
        try
        {
            foreach (var req in Plan(pasted, feed).Skip(1))
            {
                var check = ctx.Validate.For(req);
                var r = f.Fetch(req, check: check);
                if (r.Class == RClass.Guest)
                {
                    ctx.Log.Warn("guest page during recon: logging in again");
                    ctx.Login.ReloginAfterExpiry();
                    r = f.Fetch(req, check: check);
                }
                outcomes.Add(Outcome(ctx, r));
            }
        }
        finally { f.Policy.AllowTopicMsg = false; }
        return outcomes;
    }

    private static ReconOutcome Outcome(RunContext ctx, FetchResult r) =>
        new(r.Request, r.Url, r.Status, r.Class.Name(), r.Reason, ctx.Recorder.LastRawId);

    /// <summary>The responses of the newest recon run, from the raw store (no request).</summary>
    public static (RunInfo? Run, List<StoredResponse> Responses) Report(Archive archive, RawStore raw)
    {
        var run = archive.Connection.Scalar("SELECT max(id) FROM crawl_runs WHERE kind = 'recon'") is long id ? archive.Run(id) : null;
        return (run, run is null ? [] : raw.ForRun(run.Id));
    }

    /// <summary>For the dry run: the request count is the plan plus a possible login (5) or re-login (6).</summary>
    public static string LoginNote(bool savedSession) => savedSession
        ? "The saved session is checked by the board index request; if it has expired, a login adds 5 requests."
        : "No saved session: a login comes first (login page twice, POST, check, then the board index: 5 requests in place of the 1).";

    public static int MaxRequests(int planned, bool savedSession) => savedSession ? planned + 5 : planned + 4;

    public static bool HasSavedSession(CookieStore store, IClock clock)
    {
        var jar = new CookieJar();
        return store.TryLoad(jar, clock.UtcNow) && jar.Count > 0;
    }
}
