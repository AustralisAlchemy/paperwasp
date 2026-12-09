using Paperwasp.Cli;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

public class LiveTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);

    private static FetchResult Result(Request r, int status, RClass cls, int bytes, double dur) => new()
    {
        Request = r, Url = TestKit.Base, Method = "GET", Status = status, Headers = new Dictionary<string, string>(), Body = new byte[bytes],
        Class = cls, Reason = "ok", FetchedAt = T0, Duration = dur,
    };

    internal static LiveModel Sample()
    {
        var m = new LiveModel("recon", 6, T0, 4.0);
        var bi = Request.BoardIndex();
        m.On(new FetchActivity(FetchPhase.Sending, bi, TestKit.Base), T0);
        m.On(new FetchActivity(FetchPhase.Received, bi, TestKit.Base, Result: Result(bi, 200, RClass.Valid, 81_000, 0.42)), T0.AddSeconds(1));
        m.On(new FetchActivity(FetchPhase.Received, bi, TestKit.Base, Result: Result(bi, 200, RClass.Unexpected, 67_000, 0.40)), T0.AddSeconds(5));
        m.On(new FetchActivity(FetchPhase.Waiting, Request.Feed(), TestKit.Base + "?action=.xml;type=smf;sa=recent;limit=255", 3.2, "pacing"), T0.AddSeconds(10));
        return m;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Panel_lines_have_the_same_width_and_show_the_numbers(bool psychedelic)
    {
        var was = LiveModel.Psychedelic;
        LiveModel.Psychedelic = psychedelic;
        try
        {
            var m = Sample();
            var segs = m.Render(T0.AddSeconds(10), 120, TestKit.Base, 8);
            var lines = segs.Select(LiveModel.Plain).ToList();
            Assert.Equal(LiveModel.Height, lines.Count);
            Assert.All(lines, l => Assert.Equal(120, l.Length));
            Assert.Contains("paperwasp recon", lines[0]);
            Assert.Contains("● running · 10s", lines[0]);
            Assert.Contains("2 of 6 requests done", lines[1]);
            Assert.StartsWith("│  33.3%  ", lines[1]);
            Assert.Contains("about 20s to go · should be done around", lines[2]); // 5 s per request so far, 4 left
            Assert.StartsWith("├", lines[3]);
            Assert.Contains("now        next: recent-posts feed in 3.2s", lines[4]);
            Assert.Contains("?action=.xml;type=smf;sa=recent;limit=255", lines[4]);
            Assert.Contains("√ 1 fine   × 1 pages that looked wrong", lines[5]);
            Assert.Contains("last 2     ●●   ", lines[6]);
            Assert.Contains("● fine ● not found ● retried ● problem", lines[6]);
            Assert.Contains("server     quick, about 0.4s a page · normal pace: 3–5s pause between pages", lines[7]);
            Assert.Contains("2 pages", lines[8]);
            Assert.Contains("144.5 KB", lines[8]);
            Assert.Contains("last issue none", lines[9]);
            Assert.StartsWith("├", lines[10]);
            Assert.Contains("Ctrl+C stops after the current page", lines[11]);
            Assert.StartsWith("└", lines[12]);
            Assert.Equal(psychedelic, segs.SelectMany(l => l).Any(s => s.Fg is not null));
        }
        finally { LiveModel.Psychedelic = was; }
    }

    [Fact]
    public void Queue_progress_covers_the_kinds_with_work_and_finish_replaces_the_eta()
    {
        var m = Sample();
        m.Queue = new RunProgress(1, 30, 30, 90, 32, 1_000_000, TimeSpan.FromMinutes(2), new Dictionary<string, int> { ["set_aside"] = 1 }, null,
            new Dictionary<string, KindProgress> { ["board"] = new(351, 0, 0), ["topic"] = new(23, 90, 1) });
        Assert.Equal((24L, 114L), m.Progress); // listings were done before this run: not part of the bar
        var lines = m.Render(T0.AddMinutes(2), 120, null, 0).Select(LiveModel.Plain).ToList();
        Assert.Contains("24 of 114 topic pages done", lines[1]); // one kind with work: named
        Assert.DoesNotContain("listings", lines[2]);
        Assert.Contains("! 1 set aside to try again later", lines[5]);
        m.Queue = m.Queue with { ByKind = new Dictionary<string, KindProgress> { ["board"] = new(3, 2, 0), ["topic"] = new(23, 90, 1) } };
        lines = m.Render(T0.AddMinutes(2), 140, null, 0).Select(LiveModel.Plain).ToList();
        Assert.Contains("27 of 119 pages done", lines[1]);
        Assert.Contains("listings 3/5", lines[2]);
        Assert.Contains("topic pages 23/114 ×1", lines[2]);
        m.Finished = "completed";
        lines = m.Render(T0.AddMinutes(2), 80, null, 0).Select(LiveModel.Plain).ToList();
        Assert.Contains("■ completed", lines[0]);
        Assert.Contains("√ finished: nothing left to fetch", lines[2]);
        Assert.DoesNotContain("to go", lines[2]);
        Assert.All(lines, l => Assert.Equal(80, l.Length));
    }

    private sealed class FakeControl : IRunControl
    {
        public bool StopRequested { get; private set; }
        public bool PauseRequested { get; private set; }
        public bool IsPaused { get; set; }
        public void SetPaused(bool paused) { PauseRequested = paused; if (!paused) IsPaused = false; }
        public void RequestStop() => StopRequested = true;
    }

    [Fact]
    public void Keys_pause_resume_and_stop_only_on_a_second_S()
    {
        var m = Sample();
        var run = new FakeControl();
        Assert.Equal("pause requested: holding after the current page", RunKeys.Handle(ConsoleKey.P, T0, m, run));
        Assert.Equal(RunState.Pausing, RunKeys.StateOf(run));
        run.IsPaused = true;
        Assert.Equal(RunState.Paused, RunKeys.StateOf(run));
        Assert.Null(RunKeys.Handle(ConsoleKey.Spacebar, T0, m, run)); // resume; the runner logs it
        Assert.Equal(RunState.Running, RunKeys.StateOf(run));

        Assert.Null(RunKeys.Handle(ConsoleKey.S, T0, m, run));
        Assert.False(run.StopRequested);
        Assert.NotNull(m.ConfirmStopUntil);
        Assert.Null(RunKeys.Handle(ConsoleKey.X, T0.AddSeconds(1), m, run)); // any other key cancels
        Assert.Null(m.ConfirmStopUntil);
        RunKeys.Handle(ConsoleKey.S, T0, m, run);
        Assert.Null(RunKeys.Handle(ConsoleKey.S, T0.AddSeconds(10), m, run)); // too late: asks again
        Assert.False(run.StopRequested);
        Assert.Equal("stop requested: stopping after the current page", RunKeys.Handle(ConsoleKey.S, T0.AddSeconds(11), m, run));
        Assert.True(run.StopRequested);
        Assert.Equal(RunState.Stopping, RunKeys.StateOf(run));
    }

    [Fact]
    public void Pauses_show_on_the_panel_and_leave_the_eta_alone()
    {
        var m = Sample();
        m.Controls = true;
        var lines = m.Render(T0.AddSeconds(10), 120, null, 0).Select(LiveModel.Plain).ToList();
        Assert.Contains("[P] pause     [S] stop", lines[11]);
        m.SetState(RunState.Paused, T0.AddSeconds(10));
        lines = m.Render(T0.AddMinutes(5).AddSeconds(10), 120, null, 0).Select(LiveModel.Plain).ToList();
        Assert.Contains("|| paused", lines[0]);
        Assert.Contains("on hold while paused", lines[2]);
        Assert.Contains("|| paused for 5m00s", lines[4]);
        Assert.Contains("[P] resume", lines[11]);
        m.SetState(RunState.Running, T0.AddMinutes(5).AddSeconds(10));
        Assert.Equal(TimeSpan.FromMinutes(5), m.PausedTime(T0.AddHours(1)));
        Assert.Equal(TimeSpan.FromSeconds(10), m.Active(T0.AddMinutes(5).AddSeconds(10)));
        Assert.Equal(TimeSpan.FromSeconds(20), m.Eta(T0.AddMinutes(5).AddSeconds(10))); // the pause doesn't slow the estimate
        lines = m.Render(T0.AddMinutes(6), 120, null, 0).Select(LiveModel.Plain).ToList();
        Assert.Contains("paused 5m00s in all", lines[8]);
    }

    [Fact]
    public void The_strip_shows_one_dot_per_page_newest_last_and_the_finish_time()
    {
        var local = new DateTimeOffset(2026, 12, 7, 9, 0, 0, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 12, 7, 9, 0, 0)));
        Assert.Equal("10:30", LiveModel.Finish(local, TimeSpan.FromMinutes(90)));
        Assert.Equal("Tue 04:00", LiveModel.Finish(local, TimeSpan.FromHours(19)));
        var m = new LiveModel("crawl", 0, T0, 4.0);
        var t = Request.Topic(1);
        foreach (var (st, cls) in new[] { (200, RClass.Valid), (500, RClass.Transient), (404, RClass.NotFound), (200, RClass.Unexpected) })
            m.On(new FetchActivity(FetchPhase.Received, t, "u", Result: Result(t, st, cls, 10, 0.4)), T0.AddSeconds(30));
        Assert.Equal([PageMark.Fine, PageMark.Retried, PageMark.Missing, PageMark.Problem], m.Recent);
        for (var i = 0; i < LiveModel.RecentMax + 10; i++)
            m.On(new FetchActivity(FetchPhase.Received, t, "u", Result: Result(t, 200, RClass.Valid, 10, 2.0)), T0.AddMinutes(1));
        Assert.Equal(LiveModel.RecentMax, m.Recent.Count);
        Assert.All(m.Recent, r => Assert.Equal(PageMark.Fine, r));
        Assert.Equal("quick", LiveModel.Speed(0.4));
        Assert.Equal("a bit slow", LiveModel.Speed(1.0));
        Assert.Equal("slow", LiveModel.Speed(2.0));
        m.SetPace(1.5);
        var lines = m.Render(T0.AddMinutes(2), 120, null, 0).Select(LiveModel.Plain).ToList();
        Assert.Contains("server     slow, about 2.0s a page · going easier on it: 4.5–7.5s pauses instead of 3–5s", lines[7]);
        Assert.Contains("1 server hiccups (tried again)", lines[5]);
        var clean = new LiveModel("crawl", 0, T0, 4.0);
        clean.On(new FetchActivity(FetchPhase.Received, t, "u", Result: Result(t, 200, RClass.Valid, 10, 0.4)), T0.AddSeconds(5));
        Assert.Contains("health     √ all good: all 1 pages this run came back fine", LiveModel.Plain(clean.Render(T0.AddSeconds(6), 120, null, 0)[5]));
    }

    [Fact]
    public void Warnings_become_the_last_issue()
    {
        var m = Sample();
        m.Issue(T0, "set aside https://forum.example/talk/index.php/topic,14152.0.html for 60 min (HTTP 500)");
        m.Issue(T0, "set aside https://forum.example/talk/index.php/topic,14152.0.html for 60 min (HTTP 500)");
        var line = LiveModel.Plain(m.Render(T0.AddSeconds(10), 140, "https://forum.example/talk/index.php", 0)[9]);
        Assert.Contains("set aside /topic,14152.0.html for 60 min (HTTP 500)  (2 so far; see the log)", line);
    }

    [Fact]
    public void Gaps_slowdowns_and_descriptions()
    {
        var m = new LiveModel("crawl", 0, T0, 4.0) { PostsPerPage = 50 };
        var t = Request.Topic(3809, 50);
        m.On(new FetchActivity(FetchPhase.Sending, t, "u"), T0);
        m.On(new FetchActivity(FetchPhase.Received, t, "u", Result: Result(t, 200, RClass.Valid, 1000, 0.5)), T0.AddSeconds(0.5));
        m.On(new FetchActivity(FetchPhase.Sending, t, "u"), T0.AddSeconds(4.5));
        Assert.Equal([4.0], m.Gaps);
        Assert.Equal("topic 3809 · page 2", m.Describe(t));
        Assert.Equal("board 3 · page 3", m.Describe(Request.Board(3, 100)));
        m.SetPace(1.5); m.SetPace(1.5); m.SetPace(1.0); m.SetPace(2.25);
        Assert.Equal(2, m.Slowdowns);
        Assert.Equal([0.5], m.ServerTimes);
        Assert.Equal(0.95, LiveModel.Percentile([0.1, 0.2, 0.95], 0.95));
        Assert.Equal(new Rgb(255, 0, 0), Rgb.Hsv(1.0));
        Assert.Equal(new Rgb(0, 0, 255), Rgb.Hsv(-1.0 / 3));
    }

    [Fact]
    public void Truecolour_segments_become_24_bit_codes()
    {
        var sb = new System.Text.StringBuilder();
        LiveModel.Ansi(sb, [new("a", ConsoleColor.Gray, new Rgb(1, 2, 3)), new("b", ConsoleColor.Gray, new Rgb(1, 2, 3)), new("c")]);
        Assert.Equal("\x1b[38;2;1;2;3mab\x1b[37mc\x1b[0m\x1b[K\n", sb.ToString());
    }

    [Fact]
    public void Frames_overwrite_in_place_without_blanking()
    {
        var panel = new List<List<Seg>> { new() { new("ab", ConsoleColor.Green), new("cd", ConsoleColor.Green), new("e", ConsoleColor.Red) }, new() { new("x") } };
        var first = LiveModel.Frame(0, [], panel);
        Assert.Equal("\r\x1b[92mabcd\x1b[91me\x1b[0m\x1b[K\n\x1b[37mx\x1b[0m\x1b[K\n", first); // colour codes only on change
        var next = LiveModel.Frame(2, [[new("log line")]], panel);
        Assert.StartsWith("\x1b[2A\r\x1b[37mlog line\x1b[0m\x1b[K\n\x1b[92m", next); // up over the old panel, log line first
        Assert.DoesNotContain("     ", next); // nothing blanked with spaces
        Assert.Equal(3, next.Count(c => c == '\n'));
    }

    [Fact]
    public void Narrow_and_wide_consoles_are_clamped()
    {
        Assert.All(Sample().Render(T0, 20, null, 1), l => Assert.Equal(60, LiveModel.Plain(l).Length));
        Assert.All(Sample().Render(T0, 400, null, 2), l => Assert.Equal(140, LiveModel.Plain(l).Length));
    }

    [Fact]
    public void Request_log_lines_are_shortened_and_coloured_by_status_and_class()
    {
        var segs = LiveModel.FormatLog(T0, LogLevel.Info, $"GET {TestKit.Base}/topic,3809.100.html -> 200 68713 B 0.42 s (valid: ok)", TestKit.Base);
        var text = LiveModel.Plain(segs);
        Assert.Contains("↓ GET  /topic,3809.100.html  200  67.1 KB  0.42s  valid", text);
        Assert.DoesNotContain("(ok)", text);
        var newConn = LiveModel.Plain(LiveModel.FormatLog(T0, LogLevel.Info,
            $"GET {TestKit.Base}/topic,3809.100.html -> 200 68713 B 0.42 s [new connection 0.18 s] (valid: ok)", TestKit.Base));
        Assert.Contains("↓ GET  /topic,3809.100.html  200  67.1 KB  0.42s  valid", newConn);
        Assert.Contains(segs, s => s.Text == "  200" && s.Color == ConsoleColor.Green);
        var bad = LiveModel.FormatLog(T0, LogLevel.Info, $"GET {TestKit.Base}/topic,5.0.html -> 503 10 B 0.10 s (maintenance: 503 maintenance)", TestKit.Base);
        Assert.Contains(bad, s => s.Text == "  503" && s.Color == ConsoleColor.Red);
        Assert.Contains(bad, s => s.Text == "maintenance" && s.Color == ConsoleColor.Red);
        Assert.Contains(LiveModel.FormatLog(T0, LogLevel.Warn, "careful", null), s => s.Text == "! careful" && s.Color == ConsoleColor.Yellow);
        Assert.Equal("/ (board index)", LiveModel.Shorten(TestKit.Base, TestKit.Base));
    }

    [Fact]
    public void Fetcher_reports_waiting_sending_and_received()
    {
        using var rig = TestKit.MakeRig();
        var seen = new List<FetchActivity>();
        rig.Fetcher.Activity += seen.Add;
        rig.Fetcher.Activity += _ => throw new InvalidOperationException("observers can't break a fetch");
        rig.Login.Ensure();
        Assert.Equal(FetchPhase.Sending, seen[0].Phase);
        Assert.Contains(seen, a => a.Phase == FetchPhase.Waiting && a.WaitSeconds >= 2 && a.Why == "pacing");
        Assert.Equal(seen.Count(a => a.Phase == FetchPhase.Sending), seen.Count(a => a.Phase == FetchPhase.Received));
        Assert.Equal(RClass.Valid, seen.Last(a => a.Phase == FetchPhase.Received).Result!.Class);
    }

    [Fact]
    public void Runner_reports_queue_progress()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        for (var t = 1; t <= 3; t++) ctx.Queue.Add(Request.Topic(t), 50, $"topic:{t}");
        var seen = new List<RunProgress>();
        ctx.NewRunner().Execute("test", new RunnerOptions { KeepAwake = false, OnProgress = seen.Add });
        Assert.Equal([0, 1, 2, 3], seen.Select(p => p.Pages));
        Assert.Equal([3L, 2, 1, 0], seen.Select(p => p.Pending));
    }

    [Fact]
    public async Task Runner_holds_between_pages_while_paused_and_a_stop_ends_the_pause()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        for (var t = 1; t <= 3; t++) ctx.Queue.Add(Request.Topic(t), 50, $"topic:{t}");
        var runner = ctx.NewRunner();
        var pausedAt = -1;
        var fetchedWhilePaused = false;
        Task? resumer = null;
        var res = runner.Execute("test", new RunnerOptions
        {
            KeepAwake = false,
            OnProgress = p =>
            {
                if (p.Pages == 1 && pausedAt < 0)
                {
                    pausedAt = p.Pages;
                    runner.SetPaused(true);
                    resumer = Task.Run(() =>
                    {
                        SpinWait.SpinUntil(() => runner.IsPaused, 5000);
                        runner.SetPaused(false);
                    });
                }
                if (runner.IsPaused && p.Pages != 1) fetchedWhilePaused = true;
            },
        });
        await resumer!;
        Assert.Equal("completed", res.Status);
        Assert.Equal(3, res.Pages);
        Assert.False(runner.IsPaused);
        Assert.False(fetchedWhilePaused);

        for (var t = 4; t <= 5; t++) ctx.Queue.Add(Request.Topic(t), 50, $"topic:{t}");
        var r2 = ctx.NewRunner();
        r2.SetPaused(true);
        var stopper = Task.Run(() =>
        {
            SpinWait.SpinUntil(() => r2.IsPaused, 5000);
            r2.RequestStop();
        });
        var res2 = r2.Execute("test", new RunnerOptions { KeepAwake = false });
        await stopper;
        Assert.Equal("interrupted", res2.Status);
        Assert.Equal(0, res2.Pages);
        Assert.Equal(2L, ctx.Queue.PendingCount); // nothing lost: the next run picks them up
    }
}
