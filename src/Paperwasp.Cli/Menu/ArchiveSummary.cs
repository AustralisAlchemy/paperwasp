using Paperwasp.Config;
using Paperwasp.Storage;

namespace Paperwasp.Cli.Menu;

/// <summary>What the desktop shows about the archive: counts, topic-page progress, last run and readiness (read-only).</summary>
public sealed record ArchiveSummary(long Topics, long Posts, long Members, long TopicPagesDone, long TopicPagesTotal,
    long? LastRunId, string? LastRunKind, string? LastRunStatus, bool Running)
{
    public bool? HasCredentials { get; init; }
    public bool? HasSession { get; init; }
    public bool ListingsDone { get; init; }
    public bool TopicsDone { get; init; }
    public bool MembersDone { get; init; }

    /// <summary>Null when there is no archive yet or it can't be read (the menu must open regardless).</summary>
    public static ArchiveSummary? Load(string archivePath, int postsPerPage, AppConfig? cfg = null)
    {
        bool? hasCreds = null, hasSession = null;
        if (cfg is not null)
        {
            try
            {
                var store = SecretStores.Credentials(cfg);
                var cred = store.GetCredential(cfg.CredentialTarget);
                hasCreds = cred is not null && cred.Password.Length > 0 && (cred.Username.Length > 0 || cfg.Forum.Username.Length > 0);
                hasSession = SecretStores.Cookies(cfg, store).Exists;
            }
            catch (Exception e) when (e is ConfigError or UnauthorizedAccessException or InvalidOperationException or IOException) { }
        }
        if (!File.Exists(archivePath))
            return cfg is null ? null : new(0, 0, 0, 0, 0, null, null, null, false) { HasCredentials = hasCreds, HasSession = hasSession };
        try
        {
            using var c = Db.OpenReadOnly(archivePath);
            long L(string sql)
            {
                using var cmd = c.CreateCommand();
                cmd.CommandText = sql;
                cmd.Parameters.AddWithValue("$pp", postsPerPage);
                return cmd.ExecuteScalar() is { } v and not DBNull ? Convert.ToInt64(v, System.Globalization.CultureInfo.InvariantCulture) : 0;
            }
            bool Has(string table) => L($"SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = '{table}'") > 0;
            bool Completed(string kind) => L($"SELECT count(*) FROM crawl_runs WHERE kind = '{kind}' AND status = 'completed'") > 0;
            if (!Has("crawl_runs"))
                return cfg is null ? null : new(0, 0, 0, 0, 0, null, null, null, false) { HasCredentials = hasCreds, HasSession = hasSession };
            long topics = 0, posts = 0, members = 0, total = 0;
            if (Has("topics"))
            {
                topics = L("SELECT count(*) FROM topics");
                posts = L("SELECT count(*) FROM posts");
                members = L("SELECT count(*) FROM members");
                total = L("SELECT coalesce(sum((replies + 1 + $pp - 1) / $pp), 0) FROM topics WHERE replies IS NOT NULL AND coalesce(is_moved, 0) = 0");
            }
            var done = L("SELECT count(*) FROM work_queue WHERE kind = 'topic' AND status = 'done'");
            var listingsDone = Completed("crawl-listings");
            var topicsDone = Completed("crawl-topics");
            var membersDone = Completed("crawl-members");
            using var run = c.CreateCommand();
            run.CommandText = "SELECT id, kind, status FROM crawl_runs ORDER BY id DESC LIMIT 1";
            using var r = run.ExecuteReader();
            var s = r.Read()
                ? new ArchiveSummary(topics, posts, members, done, total, r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(2) == "running")
                : new ArchiveSummary(topics, posts, members, done, total, null, null, null, false);
            return s with
            {
                HasCredentials = hasCreds, HasSession = hasSession,
                ListingsDone = listingsDone, TopicsDone = topicsDone, MembersDone = membersDone,
            };
        }
        catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or InvalidOperationException)
        {
            return null;
        }
    }
}
