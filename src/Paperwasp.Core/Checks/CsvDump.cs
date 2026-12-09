using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Paperwasp.Storage;

namespace Paperwasp.Checks;

/// <summary>
/// CSV files for Excel (brief §8.18): UTF-8 with BOM; cells starting = + - @, tab or CR get a leading apostrophe so
/// Excel never runs them as formulas; posts.csv cuts text at 32,000 characters (Excel's cell limit is 32,767) and flags
/// it. Email addresses never appear (no table holds any). Read-only.
/// </summary>
public static class CsvDump
{
    public const int MaxCell = 32_000;

    private static readonly (string File, string Sql)[] Files =
    [
        ("boards.csv", "SELECT id, category_id, parent_id, collection, name, is_redirect, redirect_clicks, index_topics, index_posts, first_seen_at, last_seen_at FROM boards ORDER BY id"),
        ("topics.csv", """
            SELECT id, board_id, collection, subject, starter_id, starter_name, replies, views, is_sticky, is_locked, has_poll, is_moved, moved_to,
                first_msg_id, last_msg_id, created_utc, first_seen_at, last_seen_at FROM topics ORDER BY id
            """),
        ("posts_lite.csv", """
            SELECT p.msg_id, p.topic_id, p.board_id, p.collection, p.position, p.author_id, p.author_name, p.posted_utc, p.version,
                p.content_hash, v.subject, v.edit_utc, v.edit_by, length(v.body_text) AS text_chars, p.missing_status
            FROM posts p JOIN post_versions v ON v.msg_id = p.msg_id AND v.version = p.version ORDER BY p.msg_id
            """),
        ("posts.csv", """
            SELECT p.msg_id, p.topic_id, p.board_id, p.collection, p.position, p.author_id, p.author_name, p.posted_utc, p.version,
                p.content_hash, v.subject, v.edit_utc, v.edit_by, v.body_text, v.body_text_noquotes, p.missing_status
            FROM posts p JOIN post_versions v ON v.msg_id = p.msg_id AND v.version = p.version ORDER BY p.msg_id
            """),
        ("quotes.csv", """
            SELECT q.msg_id, q.version, q.seq, q.depth, q.author, q.link_kind, q.quoted_msg_id, q.quoted_topic_id, q.quoted_member_id, q.time_utc, q.header
            FROM quotes q JOIN posts p ON p.msg_id = q.msg_id AND p.version = q.version ORDER BY q.msg_id, q.seq
            """),
        ("attachments.csv", "SELECT attach_id, msg_id, name, size_text, size_bytes, width, height, is_image, thumb_id, count_kind, count, inline FROM attachments ORDER BY attach_id"),
        ("media.csv", """
            SELECT m.msg_id, m.version, m.seq, m.kind, m.url FROM post_media m JOIN posts p ON p.msg_id = m.msg_id AND p.version = m.version
            ORDER BY m.msg_id, m.seq
            """),
        ("links.csv", """
            SELECT l.msg_id, l.version, l.seq, l.kind, l.target_id, l.href, l.text FROM post_links l JOIN posts p ON p.msg_id = l.msg_id AND p.version = l.version
            ORDER BY l.msg_id, l.seq
            """),
        ("members.csv", "SELECT id, name, position, registered_on, website_url, post_count, first_seen_at, last_seen_at FROM members ORDER BY id"),
    ];

    public static string Cell(object? v)
    {
        if (v is null or DBNull) return "";
        var s = Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
        if (v is string && s.Length > 0 && s[0] is '=' or '+' or '-' or '@' or '\t' or '\r') s = "'" + s;
        return s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : s;
    }

    /// <summary>Writes every file; returns (file, rows) in order.</summary>
    public static List<(string File, long Rows)> Write(SqliteConnection a, string dir)
    {
        Directory.CreateDirectory(dir);
        var result = new List<(string, long)>();
        foreach (var (file, sql) in Files)
        {
            using var w = new StreamWriter(Path.Combine(dir, file), false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            using var cmd = a.Cmd(sql);
            using var r = cmd.ExecuteReader();
            var cut = file == "posts.csv";
            var names = Enumerable.Range(0, r.FieldCount).Select(r.GetName).ToList();
            if (cut) names.Add("text_cut");
            w.Write(string.Join(',', names.Select(Cell)));
            w.Write("\r\n");
            long rows = 0;
            while (r.Read())
            {
                var wasCut = false;
                var cells = new List<string>(names.Count);
                for (var i = 0; i < r.FieldCount; i++)
                {
                    var v = r.IsDBNull(i) ? null : r.GetValue(i);
                    if (cut && v is string s && s.Length > MaxCell) { v = s[..MaxCell]; wasCut = true; }
                    cells.Add(Cell(v));
                }
                if (cut) cells.Add(wasCut ? "1" : "0");
                w.Write(string.Join(',', cells));
                w.Write("\r\n");
                rows++;
            }
            result.Add((file, rows));
        }
        return result;
    }
}
