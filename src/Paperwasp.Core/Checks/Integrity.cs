using System.Globalization;
using Microsoft.Data.Sqlite;
using Paperwasp.Crawl;
using Paperwasp.Storage;

namespace Paperwasp.Checks;

/// <param name="Problems">Findings that point at something wrong (a WARN line each check).</param>
public sealed record IntegrityReport(List<string> Lines, int Problems);

/// <summary>
/// Read-only integrity checks over the archive and raw store (brief §8.18): counts against the board index, posts
/// against reply counts, position gaps, authorless posts, msgs in two topics, orphans, raw hashes and version rates,
/// plus totals and what isn't crawled yet. Boards never walked are reported as not crawled, not as wrong.
/// </summary>
public static class Integrity
{
    private static string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);

    public static IntegrityReport Run(SqliteConnection a, RawStore raw, long member, int limit = 20, bool hashes = true)
    {
        var lines = new List<string>();
        var problems = 0;

        void Check(string title, List<string> findings, string okText)
        {
            if (findings.Count == 0) { lines.Add($"  ok   {title}: {okText}"); return; }
            problems++;
            lines.Add($"  WARN {title}: {N(findings.Count)} finding(s)");
            foreach (var f in findings.Take(limit)) lines.Add($"         {f}");
            if (findings.Count > limit) lines.Add($"         ... and {N(findings.Count - limit)} more");
        }
        List<string> Rows(string sql, Func<SqliteDataReader, string> f)
        {
            var l = new List<string>();
            using var cmd = a.Cmd(sql);
            using var r = cmd.ExecuteReader();
            while (r.Read()) l.Add(f(r));
            return l;
        }
        long L(string sql) => a.Long(sql);

        // totals
        lines.Add("Totals:");
        lines.Add($"  {N(L("SELECT count(*) FROM categories"))} categories, {N(L("SELECT count(*) FROM boards"))} boards, " +
                  $"{N(L("SELECT count(*) FROM topics"))} topics, {N(L("SELECT count(*) FROM posts"))} posts " +
                  $"({N(L("SELECT count(*) FROM post_versions"))} versions), {N(L("SELECT count(*) FROM members"))} members");
        lines.Add($"  {N(L("SELECT count(*) FROM attachments"))} attachments, {N(L("SELECT count(*) FROM quotes"))} quotes, " +
                  $"{N(L("SELECT count(*) FROM post_links"))} links, {N(L("SELECT count(*) FROM post_media"))} media URLs, " +
                  $"{N(L("SELECT count(*) FROM signatures"))} signatures, {N(L("SELECT count(*) FROM member_observations"))} poster observations");
        lines.Add($"  edited posts: {N(L("SELECT count(DISTINCT msg_id) FROM post_versions WHERE edit_utc IS NOT NULL"))}, " +
                  $"guest-authored posts: {N(L("SELECT count(*) FROM posts WHERE author_id IS NULL"))}");

        // board counts against the newest stored board index (children subtracted)
        lines.Add("Checks:");
        var idx = BoardCrawl.LatestIndex(raw, member);
        var walked = Rows("SELECT DISTINCT board_id FROM topics WHERE last_listing_raw_id IS NOT NULL", r => r.GetInt64(0).ToString(CultureInfo.InvariantCulture))
            .Select(long.Parse).ToHashSet();
        var boardFindings = new List<string>();
        var notWalked = new List<string>();
        var awaitingPosts = 0;
        if (idx is { } latest)
            foreach (var b in ReconReport.Counts(latest.Index).Where(b => !b.IsRedirect))
            {
                if (!walked.Contains(b.BoardId)) { notWalked.Add($"{b.BoardId} {b.Name}"); continue; }
                var topics = a.Long("SELECT count(*) FROM topics WHERE board_id = $b AND coalesce(is_moved, 0) = 0 AND last_listing_raw_id IS NOT NULL", ("$b", b.BoardId));
                var listed = a.Long("SELECT coalesce(sum(replies + 1), 0) FROM topics WHERE board_id = $b AND coalesce(is_moved, 0) = 0 AND last_listing_raw_id IS NOT NULL", ("$b", b.BoardId));
                // archived posts are compared only once every listed topic of the board has posts
                // (before the topic crawl reaches a board, "not crawled yet" below covers it)
                var pending = a.Long("""
                    SELECT count(*) FROM topics t WHERE t.board_id = $b AND coalesce(t.is_moved, 0) = 0 AND t.last_listing_raw_id IS NOT NULL
                    AND NOT EXISTS (SELECT 1 FROM posts p WHERE p.topic_id = t.id)
                    """, ("$b", b.BoardId));
                long? posts = pending > 0 ? null : a.Long("SELECT count(*) FROM posts WHERE board_id = $b AND missing_status IS NULL", ("$b", b.BoardId));
                if (pending > 0) awaitingPosts++;
                if (topics != b.Topics || listed != b.Posts || (posts is { } p && p != b.Posts))
                    boardFindings.Add($"board {b.BoardId} {b.Name}: {N(topics)} topics (index {N(b.Topics)}), listings say {N(listed)} posts, " +
                                      (posts is { } q ? $"{N(q)} archived" : "posts not crawled yet") + $" (index {N(b.Posts)})");
            }
        else boardFindings.Add("no stored board index to compare with");
        Check("board counts vs the board index", boardFindings,
            $"{walked.Count} walked board(s) match" + (awaitingPosts > 0 ? $" ({awaitingPosts} on topics and listed posts only: their topic pages aren't crawled yet)" : ""));

        Check("posts per topic vs replies + 1", Rows("""
            SELECT t.id, t.replies + 1, count(p.msg_id) FROM topics t JOIN posts p ON p.topic_id = t.id AND p.missing_status IS NULL
            WHERE t.replies IS NOT NULL GROUP BY t.id HAVING count(p.msg_id) <> t.replies + 1 ORDER BY t.id
            """, r => $"topic {r.GetInt64(0)}: {N(r.GetInt64(2))} posts, listing says {N(r.GetInt64(1))}"),
            "every topic with posts has replies + 1 of them");

        Check("gaps in post positions", Rows("""
            SELECT topic_id, count(*), min(position), max(position) FROM posts WHERE missing_status IS NULL GROUP BY topic_id
            HAVING min(position) <> 0 OR max(position) + 1 <> count(*) ORDER BY topic_id
            """, r => $"topic {r.GetInt64(0)}: {N(r.GetInt64(1))} posts at positions {r.GetInt64(2)}..{r.GetInt64(3)}"),
            "positions run 0..n-1 in every topic");

        Check("posts without an author", Rows("SELECT msg_id FROM posts WHERE trim(author_name) = '' ORDER BY msg_id", r => $"msg {r.GetInt64(0)}"), "none");

        Check("msgs seen in two topics", Rows("""
            SELECT msg_id, group_concat(topic_id) FROM post_locations GROUP BY msg_id HAVING count(*) > 1 ORDER BY msg_id
            """, r => $"msg {r.GetInt64(0)}: topics {r.GetString(1)}"), "none (no posts moved between topics)");

        Check("posts whose topic isn't known", Rows("""
            SELECT p.msg_id, p.topic_id FROM posts p LEFT JOIN topics t ON t.id = p.topic_id WHERE t.id IS NULL ORDER BY p.msg_id
            """, r => $"msg {r.GetInt64(0)} in topic {r.GetInt64(1)}"), "none");

        Check("topics under an unknown board", Rows("""
            SELECT t.id, t.board_id FROM topics t LEFT JOIN boards b ON b.id = t.board_id WHERE b.id IS NULL ORDER BY t.id
            """, r => $"topic {r.GetInt64(0)} on board {r.GetInt64(1)}"), "none");

        // raw responses without a fetch-log row (fetch_log is written right after every raw response)
        var logged = Rows("SELECT DISTINCT raw_id FROM fetch_log WHERE raw_id IS NOT NULL", r => r.GetInt64(0).ToString(CultureInfo.InvariantCulture))
            .Select(long.Parse).ToHashSet();
        var orphans = raw.Iterate().Where(s => !logged.Contains(s.Id)).Select(s => $"raw {s.Id} {s.Kind} {s.Url}").ToList();
        Check("raw responses without a fetch-log row", orphans, $"all {N(raw.Totals().Responses)} logged");

        if (hashes)
        {
            var bad = raw.Verify(limit);
            Check("raw store SHA-256", bad, $"{N(raw.Totals().Blobs)} bodies verified");
        }

        var kinds = Rows("SELECT change_kind, count(*) FROM post_versions GROUP BY change_kind ORDER BY change_kind",
            r => $"{r.GetString(0)} {N(r.GetInt64(1))}");
        lines.Add($"  info new versions by kind: {(kinds.Count == 0 ? "none" : string.Join(", ", kinds))}");

        // not crawled yet
        lines.Add("Not crawled yet:");
        lines.Add($"  boards never walked: {N(notWalked.Count)}{(notWalked.Count > 0 ? $" ({string.Join(", ", notWalked.Take(8))}{(notWalked.Count > 8 ? ", ..." : "")})" : "")}");
        lines.Add($"  topics without posts: {N(L("SELECT count(*) FROM topics t WHERE NOT EXISTS (SELECT 1 FROM posts p WHERE p.topic_id = t.id)"))}");
        lines.Add($"  topics partly fetched: {N(L("""
            SELECT count(*) FROM (SELECT t.id FROM topics t JOIN posts p ON p.topic_id = t.id
            WHERE t.replies IS NOT NULL GROUP BY t.id HAVING count(*) < t.replies + 1)
            """))}");
        lines.Add($"  topics grown since their listing: {N(L("""
            SELECT count(*) FROM (SELECT t.id FROM topics t JOIN posts p ON p.topic_id = t.id
            WHERE t.replies IS NOT NULL GROUP BY t.id HAVING count(*) > t.replies + 1)
            """))}");
        lines.Add(problems == 0 ? "All checks pass." : $"{problems} check(s) with findings.");
        return new IntegrityReport(lines, problems);
    }
}
