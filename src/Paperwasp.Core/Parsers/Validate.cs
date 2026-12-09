using Paperwasp.Config;
using Paperwasp.Net;

namespace Paperwasp.Parsers;

/// <summary>
/// The structure check per request kind, run by the classifier before a page counts as class 1 (brief §8.12
/// Validate). A page that fails it is class 7: kept in the raw store, item marked parse_failed. Besides the
/// parsers' own checks, the per-page values seen must match the config (a listing or topic page served with a
/// different per-page setting would make every computed offset wrong).
/// </summary>
public sealed class Validate(AppConfig cfg)
{
    public static string Versions => string.Join("+", BoardIndexParser.Version, BoardPageParser.Version, TopicStructure.Version,
        MembersParser.Version, FeedParser.Version);

    /// <summary>Kinds that have a structure check.</summary>
    public static bool HasCheck(Kind k) =>
        k is Kind.BoardIndex or Kind.Board or Kind.Topic or Kind.TopicMsg or Kind.MemberList or Kind.Profile or Kind.Feed;

    /// <summary>The check for a request, or null for kinds without one (for RunnerOptions.Checks and Fetcher.Fetch).</summary>
    public StructureCheck? For(Request req) => HasCheck(req.Kind) ? Problem : null;

    /// <summary>Null when the page has the structure its request expects, else why not.</summary>
    public string? Problem(Request req, string body)
    {
        try
        {
            switch (req.Kind)
            {
                case Kind.BoardIndex:
                    BoardIndexParser.Parse(body);
                    break;
                case Kind.Board:
                    var bp = BoardPageParser.Parse(body, req.Id!.Value);
                    return PerPage(bp.Pagination, cfg.Forum.TopicsPerPage, "topics") ?? Count(bp.Topics.Count, cfg.Forum.TopicsPerPage, "topics");
                case Kind.Topic or Kind.TopicMsg:
                    var tp = TopicStructure.Parse(body, req.Id!.Value);
                    return PerPage(tp.Pagination, cfg.Forum.PostsPerPage, "posts") ?? Count(tp.Posts.Count, cfg.Forum.PostsPerPage, "posts");
                case Kind.MemberList:
                    var ml = MembersParser.ParseList(body, req.Start ?? 0);
                    return PerPage(ml.Pagination, cfg.Forum.MembersPerPage, "members") ?? Count(ml.Rows.Count, cfg.Forum.MembersPerPage, "members");
                case Kind.Profile:
                    MembersParser.ParseProfile(body, req.Id!.Value);
                    break;
                case Kind.Feed:
                    FeedParser.Parse(body);
                    break;
            }
            return null;
        }
        catch (UnexpectedStructure e) { return e.Message; }
    }

    private static string? PerPage(Pagination p, int expected, string what) =>
        p.PerPage is { } pp && pp != expected ? $"the page index shows {pp} {what} per page, the config says {expected}" : null;

    private static string? Count(int n, int max, string what) =>
        n > max ? $"{n} {what} on one page, more than the configured {max} per page" : null;
}
