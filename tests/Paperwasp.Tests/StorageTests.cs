using System.Text;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

public sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "paperwasp-tests", Guid.NewGuid().ToString("N"));
    public TempDir() { Directory.CreateDirectory(Path); }
    public string File(string name) => System.IO.Path.Combine(Path, name);
    public void Dispose()
    {
        try { Directory.Delete(Path, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

public class StorageTests
{
    private static readonly ForumUrls Urls = new(TestKit.Base);

    private static FetchResult Result(Request req, int status, byte[] body, RClass cls = RClass.Valid, string type = "text/html; charset=UTF-8",
        Dictionary<string, string>? headers = null, IReadOnlyList<string>? setCookies = null, long? member = 7482)
    {
        var h = headers ?? new Dictionary<string, string>();
        if (type.Length > 0) h["content-type"] = type;
        return new FetchResult
        {
            Request = req, Url = Urls.UrlFor(req), Method = req.Method, Status = status, Headers = h, SetCookies = setCookies ?? [],
            Body = body, Class = cls, Reason = "test", MemberId = member, FetchedAt = new DateTimeOffset(2026, 12, 6, 1, 2, 3, TimeSpan.Zero),
            ServerDate = new DateTimeOffset(2026, 12, 6, 1, 2, 3, TimeSpan.Zero), Duration = 0.4,
        };
    }

    private static byte[] Page(string sessionId = "0123456789abcdef0123456789abcdef") =>
        Encoding.UTF8.GetBytes(FakeForum.Page(7482, "abcdefghi", sessionId, "<p>Grüße</p>"));

    [Fact]
    public void Put_and_read_back_byte_exact_with_labels()
    {
        using var t = new TempDir();
        using var raw = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        // invalid UTF-8 bytes must survive exactly
        var body = Page().Concat(new byte[] { 0xff, 0xfe, 0x80, (byte)'x' }).ToArray();
        var id = raw.Put(Result(Request.Topic(5, 50), 200, body), runId: 7);
        var s = raw.Get(id)!;
        Assert.Equal("topic", s.Kind);
        Assert.Equal(5, s.ReqId);
        Assert.Equal(50, s.ReqStart);
        Assert.Equal("valid", s.RClass);
        Assert.Equal(7, s.RunId);
        Assert.Equal("2.1.7", s.SmfVersion);
        Assert.Equal(7482, s.MemberId);
        Assert.Equal("2026-12-06T01:02:03Z", s.FetchedAt);
        Assert.Equal("2026-12-06T01:02:03Z", s.ServerDate);
        Assert.StartsWith("paperwasp-", s.ToolVersion);
        var back = raw.Body(s);
        // the page redactor masks the JS session id; everything else is byte-identical
        Assert.True(s.Redacted);
        Assert.Equal(new byte[] { 0xff, 0xfe, 0x80, (byte)'x' }, back[^4..]);
        Assert.Contains("var smf_session_id = \"[REDACTED]\"", Encoding.Latin1.GetString(back));
        Assert.Contains("Grüße", raw.Text(s));
        Assert.Empty(raw.Verify());
    }

    [Fact]
    public void Bodies_are_stored_once_per_sha256_and_compressed()
    {
        using var t = new TempDir();
        using var raw = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        var body = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("<div class=\"windowbg\">hello world</div>\n", 2000)));
        raw.Put(Result(Request.Board(3), 200, body), null);
        raw.Put(Result(Request.Board(3), 200, body), null);
        var tot = raw.Totals();
        Assert.Equal(2, tot.Responses);
        Assert.Equal(1, tot.Blobs);
        Assert.True(tot.StoredBytes * 20 < tot.RawBytes);
        Assert.Equal(2, tot.ByClass["valid"]);
    }

    [Fact]
    public void Registered_secrets_urls_and_cookies_are_masked()
    {
        using var t = new TempDir();
        var secrets = new SecretRegistry();
        secrets.Add("s3cr3tsessionvalue");
        using var raw = new RawStore(t.File("raw.sqlite"), secrets);
        var body = Encoding.UTF8.GetBytes("<a href=\"x?a=s3cr3tsessionvalue\">Cookie: chocolate chip, password: none</a><input type=\"hidden\" name=\"q\" value=\"tok\">");
        var headers = new Dictionary<string, string> { ["set-cookie"] = "PHPSESSID=abc; path=/", ["location"] = "https://www.forum.test/?sesc=deadbeef" };
        var r = Result(Request.LoginPage(), 200, body, headers: headers,
            setCookies: ["PHPSESSID=abc123; path=/; domain=.forum.test", "SMFCookie11=%5B7482%5D; Max-Age=189216000; secure; HttpOnly"]);
        var s = raw.Get(raw.Put(r, null))!;
        var text = raw.Text(s);
        Assert.DoesNotContain("s3cr3tsessionvalue", text);
        Assert.Contains("Cookie: chocolate chip, password: none", text); // D35: post text survives
        Assert.Contains("value=\"[REDACTED]\"", text);
        Assert.Equal("PHPSESSID=[REDACTED]; path=/; domain=.forum.test, SMFCookie11=[REDACTED]; Max-Age=189216000; secure; HttpOnly", s.Header("set-cookie"));
        Assert.Equal("https://www.forum.test/?sesc=[REDACTED]", s.Header("location"));
        Assert.DoesNotContain("abc123", s.HeadersJson);
        // header names sorted
        Assert.True(s.HeadersJson.IndexOf("content-type", StringComparison.Ordinal) < s.HeadersJson.IndexOf("location", StringComparison.Ordinal));
    }

    [Fact]
    public void No_response_is_kept_with_status_zero_and_no_body()
    {
        using var t = new TempDir();
        using var raw = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        var s = raw.Get(raw.Put(Result(Request.Topic(1), 0, [], RClass.Transient, type: "", member: null), null))!;
        Assert.Equal(0, s.Status);
        Assert.Equal("transient", s.RClass);
        Assert.Null(s.BodySha256);
        Assert.Equal(0, s.BodyLen);
        Assert.Empty(raw.Body(s));
    }

    [Fact]
    public void Binary_bodies_are_not_redacted()
    {
        using var t = new TempDir();
        var secrets = new SecretRegistry();
        secrets.Add("PNGX");
        using var raw = new RawStore(t.File("raw.sqlite"), secrets);
        var png = new byte[] { 0x89, (byte)'P', (byte)'N', (byte)'G', (byte)'X', 0, 1, 2 };
        var s = raw.Get(raw.Put(Result(Request.Avatar(Urls.AvatarUploadPrefix + "avatar_1_2.png"), 200, png, type: "image/png"), null))!;
        Assert.False(s.Redacted);
        Assert.Equal(png, raw.Body(s));
        Assert.Equal(Urls.AvatarUploadPrefix + "avatar_1_2.png", s.ReqUrl);
    }

    [Fact]
    public void Verify_finds_a_corrupted_blob()
    {
        using var t = new TempDir();
        using var raw = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        var s = raw.Get(raw.Put(Result(Request.Board(1), 200, Page()), null))!;
        using (var other = new ZstdSharp.Compressor(3))
            raw.Connection.Exec("UPDATE blobs SET data = $d", ("$d", other.Wrap(Encoding.UTF8.GetBytes("tampered")).ToArray()));
        var problems = raw.Verify();
        Assert.Single(problems);
        Assert.Contains(s.BodySha256!, problems[0]);
    }

    [Fact]
    public void A_trained_dictionary_is_used_for_new_bodies_and_kept()
    {
        using var t = new TempDir();
        using var raw = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        var rng = new Random(3);
        for (var i = 0; i < 120; i++)
        {
            var words = string.Join(" ", Enumerable.Range(0, 300).Select(_ => "word" + rng.Next(5000)));
            raw.Put(Result(Request.Topic(i + 1), 200, Encoding.UTF8.GetBytes(FakeForum.Page(7482, "abcdefghi", "x", $"<div class=\"post\">{words}</div>"))), null);
        }
        var dictId = raw.TrainDictionary(sampleCount: 120, capacity: 16 * 1024);
        Assert.NotNull(dictId);
        var body = Encoding.UTF8.GetBytes(FakeForum.Page(7482, "abcdefghi", "x", "<div class=\"post\">fresh text</div>"));
        var s = raw.Get(raw.Put(Result(Request.Topic(999), 200, body), null))!;
        Assert.Equal(dictId, raw.Connection.Long("SELECT dict_id FROM blobs WHERE sha256 = $s", ("$s", s.BodySha256)));
        Assert.Equal(raw.Body(s), raw.Body(s.BodySha256!));
        Assert.Empty(raw.Verify());
        raw.Dispose();
        using var reopened = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        Assert.Contains("fresh text", reopened.Text(reopened.Get(s.Id)!));
    }

    [Fact]
    public void Migrations_back_up_an_existing_database_first()
    {
        using var t = new TempDir();
        var path = t.File("a.sqlite");
        using (var c = Db.Open(path))
        {
            Db.Migrate(c, path, ["CREATE TABLE x (a INTEGER)"], () => DateTimeOffset.UtcNow);
            Assert.Equal(1, c.UserVersion());
            Assert.Empty(Directory.GetFiles(t.Path, "*.bak"));
            c.Exec("INSERT INTO x VALUES (1)");
            Db.Migrate(c, path, ["CREATE TABLE x (a INTEGER)", "ALTER TABLE x ADD COLUMN b TEXT"], () => DateTimeOffset.UtcNow);
            Assert.Equal(2, c.UserVersion());
            Assert.Throws<InvalidOperationException>(() => Db.Migrate(c, path, ["CREATE TABLE x (a INTEGER)"], () => DateTimeOffset.UtcNow));
        }
        var bak = Assert.Single(Directory.GetFiles(t.Path, "*.bak"));
        using var b = Db.Open(bak, wal: false);
        Assert.Equal(1, b.UserVersion());
        Assert.Equal(1, b.Long("SELECT count(*) FROM x"));
    }

    [Fact]
    public void Transactions_roll_back_and_savepoints_undo_one_step()
    {
        using var t = new TempDir();
        using var c = Db.Open(t.File("t.sqlite"));
        c.Exec("CREATE TABLE x (a INTEGER)");
        Assert.Throws<InvalidOperationException>(() => c.Tx(() => { c.Exec("INSERT INTO x VALUES (1)"); throw new InvalidOperationException(); }));
        Assert.Equal(0, c.Long("SELECT count(*) FROM x"));
        c.Tx(() =>
        {
            c.Exec("INSERT INTO x VALUES (1)");
            Assert.Throws<UnexpectedStructure>(() => c.Savepoint<int>("page", () => { c.Exec("INSERT INTO x VALUES (2)"); throw new UnexpectedStructure("bad"); }));
            c.Tx(() => c.Exec("INSERT INTO x VALUES (3)")); // nested: joins the outer one
        });
        Assert.Equal([1L, 3L], ReadAll(c));
        Assert.True(c.IsAutocommit());
    }

    private static List<long> ReadAll(Microsoft.Data.Sqlite.SqliteConnection c)
    {
        var l = new List<long>();
        using var cmd = c.Cmd("SELECT a FROM x ORDER BY a");
        using var r = cmd.ExecuteReader();
        while (r.Read()) l.Add(r.GetInt64(0));
        return l;
    }

    [Fact]
    public void Work_queue_orders_dedups_retries_and_recovers()
    {
        using var t = new TempDir();
        var clock = new FakeClock();
        using var a = new Archive(t.File("archive.sqlite"), clock);
        var q = new WorkQueue(a, Urls, clock);
        Assert.True(q.Add(Request.Topic(20, 50), Priority.Topic));
        Assert.True(q.Add(Request.Topic(20, 0), Priority.Topic));
        Assert.True(q.Add(Request.Topic(3, 0), Priority.Topic));
        Assert.True(q.Add(Request.Board(9), Priority.Listing));
        Assert.True(q.Add(Request.Profile(4), Priority.Profile));
        Assert.False(q.Add(Request.Topic(20, 50), Priority.Listing)); // the URL is the key
        var order = new List<string>();
        WorkItem? it;
        var claimed = new List<WorkItem>();
        while ((it = q.Claim()) is not null) { order.Add(it.Request.ToString()); claimed.Add(it); }
        Assert.Equal(["board 9.0", "topic 3.0", "topic 20.0", "topic 20.50", "profile 4"], order);
        Assert.Equal(5, q.Counts()[QStatus.InProgress]);

        q.Finish(claimed[0], QStatus.Done, 11);
        var done = q.Get(claimed[0].Id)!;
        Assert.Equal(QStatus.Done, done.Status);
        Assert.Equal(11, done.LastRawId);
        Assert.NotNull(done.LastVerified);

        Assert.False(q.Requeue(Request.Topic(3, 0), Priority.ReverifyTopic)); // in progress: untouched
        Assert.Equal(4, q.Recover());
        Assert.True(q.Requeue(Request.Board(9), Priority.FullWalkListing));
        Assert.Equal(Priority.FullWalkListing, q.For(Request.Board(9))!.Priority);

        // retry later: not due until the delay passes; failed after 5 attempts
        var p = q.For(Request.Profile(4))!;
        for (var i = 1; i <= 4; i++)
        {
            Assert.Equal(QStatus.Pending, q.RetryLater(p, "set aside: x", TimeSpan.FromHours(1)));
            p = q.For(Request.Profile(4))!;
            Assert.Equal(i, p.Attempts);
        }
        Assert.Equal(QStatus.Failed, q.RetryLater(p, "set aside: x", TimeSpan.FromHours(1)));
        var t3 = q.For(Request.Topic(3, 0))!;
        q.RetryLater(t3, "later", TimeSpan.FromMinutes(10));
        Assert.Equal(1, q.WaitingCount);
        var claimedNow = new List<string>();
        while ((it = q.Claim()) is not null) claimedNow.Add(it.Request.ToString());
        Assert.DoesNotContain("topic 3.0", claimedNow);
        clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal("topic 3.0", q.Claim()!.Request.ToString());
    }

    [Fact]
    public void Runs_count_requests_from_the_fetch_log_and_abandoned_runs_close()
    {
        using var t = new TempDir();
        var clock = new FakeClock();
        using var raw = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        using var a = new Archive(t.File("archive.sqlite"), clock);
        var rec = new Recorder(raw, a);
        var run = a.StartRun("crawl", new { board = 3 });
        rec.RunId = run;
        rec.Record(Result(Request.Board(3), 200, Page()));
        rec.Record(Result(Request.Board(3, 50), 200, Page("ffffffffffffffffffffffffffffffff")));
        a.EndRun(run, "completed", null);
        var info = a.Run(run)!;
        Assert.Equal(2, info.Requests);
        Assert.True(info.Bytes > 0);
        Assert.Equal("completed", info.Status);
        Assert.Contains("\"board\":3", info.Notes);

        var stale = a.StartRun("crawl", pid: 999_999);
        Assert.Equal(1, a.CloseAbandonedRuns(pid => pid != 999_999));
        Assert.Equal("interrupted", a.Run(stale)!.Status);
    }

    [Fact]
    public void Only_one_recorder_per_raw_store()
    {
        using var t = new TempDir();
        using var raw = new RawStore(t.File("raw.sqlite"), new SecretRegistry());
        using var a = new Archive(t.File("archive.sqlite"));
        _ = new Recorder(raw, a);
        Assert.Throws<InvalidOperationException>(() => new Recorder(raw, a));
    }

    [Fact]
    public void Diagnostic_copies_are_redacted()
    {
        using var t = new TempDir();
        var secrets = new SecretRegistry();
        secrets.Add("0123456789abcdef0123456789abcdef");
        var r = Result(Request.Topic(1), 429, Page(), RClass.Blocked,
            headers: new Dictionary<string, string> { ["set-cookie"] = "PHPSESSID=zzzz9999; path=/" });
        var path = Diagnostics.Write(t.Path, r, secrets, "blocked: 429");
        var text = File.ReadAllText(path);
        Assert.Contains("blocked: 429", text);
        Assert.Contains("429", text);
        Assert.DoesNotContain("0123456789abcdef0123456789abcdef", text);
        Assert.DoesNotContain("zzzz9999", text);
        Assert.StartsWith(System.IO.Path.Combine(t.Path, "diagnostics"), path);
        Assert.NotEqual(path, Diagnostics.Write(t.Path, r, secrets, "again")); // never overwritten
    }
}
