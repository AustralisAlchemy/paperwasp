using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Checks;

public sealed record ParseCheckResult(SortedDictionary<string, (int Ok, int Problems)> ByKind, List<string> Problems, int Checked);

/// <summary>
/// Runs today's structure checks over every stored page that was (or could be) class 1: status 200, served to the
/// crawl member (the feed has no member), kinds with a check. No request is made. Used to prove the parsers on
/// stored real pages before relying on them, and after any parser change.
/// </summary>
public static class ParseCheck
{
    private static readonly string[] Kinds = ["board_index", "board", "topic", "topic_msg", "member_list", "profile", "feed"];

    /// <summary>Rebuilds the typed request a stored response was made for, or null if its fields don't make one.</summary>
    public static Request? RequestOf(StoredResponse s)
    {
        try
        {
            return KindNames.Parse(s.Kind) switch
            {
                Kind.BoardIndex => Request.BoardIndex(),
                Kind.Board => Request.Board(s.ReqId!.Value, s.ReqStart ?? 0),
                Kind.Topic => Request.Topic(s.ReqId!.Value, s.ReqStart ?? 0),
                Kind.TopicMsg => Request.TopicMsg(s.ReqId!.Value, s.ReqMsg!.Value),
                Kind.MemberList => Request.MemberList(s.ReqStart ?? 0),
                Kind.Profile => Request.Profile(s.ReqId!.Value),
                Kind.Feed => Request.Feed(s.ReqId),
                _ => null,
            };
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException) { return null; }
    }

    /// <summary>The full post parser over every stored topic page (no request): pages, posts and problems.</summary>
    public static ParseCheckResult Posts(RawStore raw, PostsParser parser, long crawlMember, int limit = 50, Action<int>? progress = null)
    {
        var byKind = new SortedDictionary<string, (int Ok, int Problems)>(StringComparer.Ordinal);
        var problems = new List<string>();
        var n = 0;
        foreach (var s in raw.Iterate(kinds: ["topic", "topic_msg"], classes: ["valid", "unexpected"]))
        {
            if (s.Status != 200 || s.MemberId != crawlMember || s.ReqId is not { } topic) continue;
            string? problem = null;
            var count = 0;
            try { count = parser.Parse(raw.Text(s), topic, ServerDate(s)).Posts.Count; }
            catch (UnexpectedStructure e) { problem = e.Message; }
            var (ok, bad) = byKind.GetValueOrDefault("pages");
            byKind["pages"] = problem is null ? (ok + 1, bad) : (ok, bad + 1);
            var (pok, _) = byKind.GetValueOrDefault("posts");
            byKind["posts"] = (pok + count, 0);
            if (problem is not null && problems.Count < limit) problems.Add($"raw {s.Id} topic {topic} start {s.ReqStart}: {problem}");
            if (++n % 1000 == 0) progress?.Invoke(n);
        }
        return new ParseCheckResult(byKind, problems, n);
    }

    public static DateTimeOffset? ServerDate(StoredResponse s) =>
        DateTimeOffset.TryParse(s.ServerDate ?? s.FetchedAt, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    public static ParseCheckResult Run(RawStore raw, Validate validate, long crawlMember, int limit = 50, Action<int>? progress = null)
    {
        var byKind = new SortedDictionary<string, (int Ok, int Problems)>(StringComparer.Ordinal);
        var problems = new List<string>();
        var n = 0;
        foreach (var s in raw.Iterate(kinds: Kinds, classes: ["valid", "unexpected"]))
        {
            if (s.Status != 200) continue;
            if (s.Kind != "feed" && s.MemberId != crawlMember) continue;
            if (RequestOf(s) is not { } req) continue;
            var problem = validate.Problem(req, raw.Text(s));
            var (ok, bad) = byKind.GetValueOrDefault(s.Kind);
            byKind[s.Kind] = problem is null ? (ok + 1, bad) : (ok, bad + 1);
            if (problem is not null && problems.Count < limit) problems.Add($"raw {s.Id} {req}: {problem}");
            if (++n % 1000 == 0) progress?.Invoke(n);
        }
        return new ParseCheckResult(byKind, problems, n);
    }
}
