using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Paperwasp.Cli.Menu;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

/// <summary>A 24-bit colour.</summary>
public readonly record struct Rgb(byte R, byte G, byte B)
{
    /// <summary>From hue (turns, any real number), saturation and value in 0..1.</summary>
    public static Rgb Hsv(double h, double s = 1, double v = 1)
    {
        h = (h % 1 + 1) % 1 * 6;
        var i = (int)Math.Floor(h);
        var f = h - i;
        double p = v * (1 - s), q = v * (1 - s * f), t = v * (1 - s * (1 - f));
        var (r, g, b) = i switch { 0 => (v, t, p), 1 => (q, v, p), 2 => (p, v, t), 3 => (p, q, v), 4 => (t, p, v), _ => (v, p, q) };
        return new((byte)Math.Round(r * 255), (byte)Math.Round(g * 255), (byte)Math.Round(b * 255));
    }

    /// <summary>Brightness scaled by k (0..1 darkens).</summary>
    public Rgb Scale(double k) => new(Clamp(R * k), Clamp(G * k), Clamp(B * k));

    /// <summary>Linear mix towards other (t = 0 this, 1 other).</summary>
    public Rgb Mix(Rgb other, double t) => new(Clamp(R + (other.R - R) * t), Clamp(G + (other.G - G) * t), Clamp(B + (other.B - B) * t));

    private static byte Clamp(double v) => (byte)Math.Clamp(Math.Round(v), 0, 255);
}

/// <summary>A piece of coloured text: a console colour, and optionally a 24-bit colour that wins where supported.</summary>
public readonly record struct Seg(string Text, ConsoleColor Color = ConsoleColor.Gray, Rgb? Fg = null);


/// <summary>One page's outcome on the panel's strip of dots.</summary>
public enum PageMark { Fine, Missing, Retried, Problem }

/// <summary>Where a run stands, as the panel shows it.</summary>
public enum RunState { Running, Pausing, Paused, Stopping }

/// <summary>
/// The state of a networked run as a live display sees it: progress, what the fetcher is doing now, whether the run is
/// healthy, how the server is answering, and a timeline of the whole run. Pure: rendering takes the time, width and
/// animation tick as arguments.
/// </summary>
public sealed class LiveModel(string title, int plannedRequests, DateTimeOffset started, double typicalGap)
{
    /// <summary>Rainbow colours (24-bit). Off with PAPERWASP_CALM set: the same panel in 16 console colours.</summary>
    public static bool Psychedelic { get; set; } = Environment.GetEnvironmentVariable("PAPERWASP_CALM") is null;

    public string Title { get; } = title;
    /// <summary>The most requests the plan can send (login-test, recon); 0 when a queue decides.</summary>
    public int Planned { get; set; } = plannedRequests;
    public DateTimeOffset Started { get; } = started;
    public double MinGap { get; init; } = 3;
    public double MaxGap { get; init; } = 5;
    public int TopicsPerPage { get; init; } = 50;
    public int PostsPerPage { get; init; } = 50;
    public int MembersPerPage { get; init; } = 50;

    public long Requests { get; private set; }
    public long Bytes { get; private set; }
    public Dictionary<RClass, int> Classes { get; } = [];
    /// <summary>The server's own time per response (a new connection's setup taken off, as the pacer judges it).</summary>
    public List<double> ServerTimes { get; } = [];
    /// <summary>Seconds from one response to the next request (the pacing gap actually kept).</summary>
    public List<double> Gaps { get; } = [];
    public double PaceMultiplier { get; private set; } = 1.0;
    public int Slowdowns { get; private set; }
    public FetchPhase? Phase { get; private set; }
    public Request? Current { get; private set; }
    public string? CurrentUrl { get; private set; }
    public DateTimeOffset? WaitUntil { get; private set; }
    public double WaitTotal { get; private set; }
    public string? WaitWhy { get; private set; }
    public DateTimeOffset? SendingSince { get; private set; }
    private DateTimeOffset? _lastReceived;
    public string? Finished { get; set; }

    /// <summary>Running, pausing, paused or stopping (from the run's controls).</summary>
    public RunState State { get; private set; } = RunState.Running;
    /// <summary>Pauses so far; the last one has no end while paused.</summary>
    public List<(DateTimeOffset From, DateTimeOffset? To)> Pauses { get; } = [];
    /// <summary>True when keys work (P, S); false for piped input.</summary>
    public bool Controls { get; set; }
    /// <summary>The footer asks for a second S until then.</summary>
    public DateTimeOffset? ConfirmStopUntil { get; set; }
    public (DateTimeOffset At, string Text)? LastIssue { get; private set; }
    public int Issues { get; private set; }

    /// <summary>The last pages' outcomes, oldest first (at most <see cref="RecentMax"/>), for the strip of dots.</summary>
    public List<PageMark> Recent { get; } = [];
    public const int RecentMax = 400;
    public const int SampleMax = 2000;

    private RunProgress? _queue;
    private readonly HashSet<string> _activeKinds = new(StringComparer.Ordinal);

    /// <summary>Queue progress. Kinds with work left at any point of this run make up the main bar.</summary>
    public RunProgress? Queue
    {
        get => _queue;
        set
        {
            _queue = value;
            if (value?.ByKind is { } bk)
                foreach (var (k, c) in bk)
                    if (c.Pending > 0) _activeKinds.Add(k);
        }
    }

    public void SetPace(double multiplier)
    {
        if (multiplier > PaceMultiplier + 1e-9) Slowdowns++;
        PaceMultiplier = multiplier;
    }

    public void SetState(RunState s, DateTimeOffset now)
    {
        if (s == State) return;
        if (State == RunState.Paused && Pauses.Count > 0 && Pauses[^1].To is null) Pauses[^1] = (Pauses[^1].From, now);
        if (s == RunState.Paused) Pauses.Add((now, null));
        State = s;
    }

    public void Issue(DateTimeOffset at, string text)
    {
        LastIssue = (at, text);
        Issues++;
    }

    public TimeSpan PausedTime(DateTimeOffset now) =>
        TimeSpan.FromTicks(Pauses.Sum(p => ((p.To ?? now) - p.From).Ticks));

    /// <summary>Time the run has been working (paused time left out).</summary>
    public TimeSpan Active(DateTimeOffset now) => now - Started - PausedTime(now);

    public void On(FetchActivity a, DateTimeOffset now)
    {
        Phase = a.Phase;
        Current = a.Request;
        CurrentUrl = a.Url;
        switch (a.Phase)
        {
            case FetchPhase.Waiting:
                WaitUntil = now.AddSeconds(a.WaitSeconds);
                WaitTotal = a.WaitSeconds;
                WaitWhy = a.Why;
                break;
            case FetchPhase.Sending:
                SendingSince = now;
                WaitUntil = null;
                if (_lastReceived is { } lr)
                {
                    Gaps.Add((now - lr).TotalSeconds);
                    if (Gaps.Count > SampleMax) Gaps.RemoveRange(0, Gaps.Count - SampleMax);
                }
                break;
            case FetchPhase.Received when a.Result is { } r:
                Requests++;
                Bytes += a.BytesOverride ?? r.Body.Length;
                Classes[r.Class] = Classes.GetValueOrDefault(r.Class) + 1;
                if (r.Duration is { } d)
                {
                    ServerTimes.Add(Math.Max(0, d - (r.ConnectSetup ?? 0)));
                    if (ServerTimes.Count > SampleMax) ServerTimes.RemoveRange(0, ServerTimes.Count - SampleMax);
                }
                Recent.Add(Mark(r.Class));
                if (Recent.Count > RecentMax) Recent.RemoveRange(0, Recent.Count - RecentMax);
                _lastReceived = now;
                break;
        }
    }

    public static string Friendly(Kind k) => k switch
    {
        Kind.BoardIndex => "index", Kind.Board => "listing", Kind.Topic or Kind.TopicMsg => "topic", Kind.Profile => "profile",
        Kind.MemberList => "members", Kind.Avatar => "avatar", Kind.Feed => "feed", Kind.Robots => "robots", _ => "login",
    };

    private static readonly string[] QueueOrder = ["board_index", "board", "topic", "topic_msg", "member_list", "profile", "avatar", "feed"];

    private static string QueueLabel(string kind) => kind switch
    {
        "board_index" => "index", "board" => "listings", "topic" => "topic pages", "topic_msg" => "msg lookups", "member_list" => "member list",
        "profile" => "profiles", "avatar" => "avatars", "feed" => "feed", _ => kind,
    };

    /// <summary>What a request is, in words: "topic 3809 · page 2".</summary>
    public string Describe(Request? r) => r is null ? "" : r.Kind switch
    {
        Kind.BoardIndex => "board index",
        Kind.Board => $"board {r.Id} · page {(r.Start ?? 0) / TopicsPerPage + 1}",
        Kind.Topic => $"topic {r.Id} · page {(r.Start ?? 0) / PostsPerPage + 1}",
        Kind.TopicMsg => $"topic {r.Id} · msg {r.Msg}",
        Kind.Profile => $"member {r.Id}",
        Kind.MemberList => $"member list · page {(r.Start ?? 0) / MembersPerPage + 1}",
        Kind.Avatar => "avatar",
        Kind.Feed => "recent-posts feed",
        Kind.LoginPage => "login page",
        Kind.LoginPost => "login (POST)",
        Kind.LoginCheck => "login check",
        _ => r.Kind.ToString(),
    };

    private bool HasQueue => Queue?.ByKind is { Count: > 0 } bk && bk.Values.Any(c => c.Done + c.Pending + c.Failed > 0);

    /// <summary>
    /// (finished, total) for the main bar. With a queue: the kinds this run works on, counted over the whole crawl (so a
    /// resumed crawl shows where the crawl stands, not just this run); failed items count as finished. Without one:
    /// requests against the plan.
    /// </summary>
    public (long Done, long Total) Progress
    {
        get
        {
            if (HasQueue)
            {
                var bk = Queue!.ByKind!;
                var kinds = bk.Keys.Where(_activeKinds.Contains).ToList();
                if (kinds.Count == 0) kinds = [.. bk.Keys];
                long done = 0, total = 0;
                foreach (var k in kinds)
                {
                    var c = bk[k];
                    done += c.Done + c.Failed;
                    total += c.Done + c.Pending + c.Failed;
                }
                return (done, total);
            }
            return (Requests, Math.Max(Planned, Requests));
        }
    }

    /// <summary>Remaining time at this run's pace so far (paused time left out), or the typical gap before there is one.</summary>
    public TimeSpan? Eta(DateTimeOffset now)
    {
        var (done, total) = Progress;
        if (Finished is not null || total <= 0) return null;
        var left = total - done;
        if (left <= 0) return TimeSpan.Zero;
        var steps = HasQueue ? Queue!.Pages : Requests;
        var typical = typicalGap * PaceMultiplier + (ServerTimes.Count > 0 ? ServerTimes.Average() : 0.5);
        var per = steps >= 2 ? Active(now).TotalSeconds / steps : typical;
        return TimeSpan.FromSeconds(per * left);
    }

    public static string Dur(TimeSpan t) => t.TotalHours >= 1
        ? $"{(int)t.TotalHours}h{t.Minutes:00}m"
        : t.TotalMinutes >= 1 ? $"{t.Minutes}m{t.Seconds:00}s" : $"{Math.Max(0, t.TotalSeconds):0}s";

    public static string Size(long b) => b >= 1048576 ? (b / 1048576.0).ToString("0.0 'MB'", CultureInfo.InvariantCulture)
        : (b / 1024.0).ToString("0.0 'KB'", CultureInfo.InvariantCulture);

    public static string Bar(double fraction, int width)
    {
        fraction = Math.Clamp(fraction, 0, 1);
        var full = (int)Math.Floor(fraction * width);
        return new string('█', full) + new string('░', width - full);
    }

    public static double Percentile(IReadOnlyList<double> values, double p)
    {
        if (values.Count == 0) return 0;
        var s = values.OrderBy(v => v).ToList();
        return s[Math.Clamp((int)Math.Ceiling(p * s.Count) - 1, 0, s.Count - 1)];
    }

    private static string F(double v, string fmt) => v.ToString(fmt, CultureInfo.InvariantCulture);

    /// <summary>A response's outcome as one dot of the strip.</summary>
    public static PageMark Mark(RClass c) => c switch
    {
        RClass.Valid => PageMark.Fine,
        RClass.NotFound => PageMark.Missing,
        RClass.Transient or RClass.Guest => PageMark.Retried,
        _ => PageMark.Problem,
    };

    /// <summary>The server's typical time over the last 20 responses, in words: quick, a bit slow, slow.</summary>
    public static string Speed(double typical) => typical < 0.8 ? "quick" : typical < 1.5 ? "a bit slow" : "slow";

    /// <summary>When the run should end, in local time: "16:23", or "Tue 16:23" when that isn't today.</summary>
    public static string Finish(DateTimeOffset now, TimeSpan left)
    {
        var end = now.Add(left).ToLocalTime();
        return end.ToString(end.Date == now.ToLocalTime().Date ? "HH:mm" : "ddd HH:mm", CultureInfo.InvariantCulture);
    }

    // ---- rendering ---------------------------------------------------------------------------------------

    private static Seg S(string text, ConsoleColor calm, Rgb psy) => new(text, calm, Psychedelic ? psy : null);

    /// <summary>Text with a hue gradient (bands of <paramref name="band"/> characters); one calm colour when not psychedelic.</summary>
    private static IEnumerable<Seg> Rainbow(string text, double hue, double step, ConsoleColor calm, double sat = 0.85, int band = 2)
    {
        if (!Psychedelic) { yield return new(text, calm); yield break; }
        for (var i = 0; i < text.Length; i += band)
            yield return new(text.Substring(i, Math.Min(band, text.Length - i)), calm, Rgb.Hsv(hue + i * step, sat));
    }

    private static readonly Rgb Good = new(110, 255, 140), Warn = new(255, 210, 60), Bad = new(255, 80, 80), Dim = new(130, 110, 170),
        White = new(255, 255, 255), Soft = new(215, 210, 235),
        Retry = new(230, 120, 255);

    /// <summary>Panel height in lines.</summary>
    public const int Height = 13;

    /// <summary>
    /// The panel: <see cref="Height"/> lines, each exactly width characters (width clamped to 60..140). Top to bottom:
    /// how far and when done; what it is doing now; is everything fine; the last pages as dots; the server; this run;
    /// the last problem; the keys.
    /// </summary>
    public List<List<Seg>> Render(DateTimeOffset now, int width, string? shortenBase, int tick)
    {
        width = Math.Clamp(width, 60, 140);
        var inner = width - 4;
        var phase = tick * 0.035; // the hue drift
        var lines = new List<List<Seg>>();
        var row = 0;

        List<Seg> Row(params IEnumerable<Seg>[] parts)
        {
            row++;
            var r = new List<Seg> { S("│ ", ConsoleColor.DarkCyan, Rgb.Hsv(phase + row * 0.06)) };
            var used = 0;
            foreach (var s in parts.SelectMany(p => p))
            {
                if (used >= inner) break;
                var t = s.Text.Length > inner - used ? s.Text[..(inner - used)] : s.Text;
                r.Add(s with { Text = t });
                used += t.Length;
            }
            r.Add(new(new string(' ', inner - used)));
            r.Add(S(" │", ConsoleColor.DarkCyan, Rgb.Hsv(phase + 0.5 - row * 0.06)));
            return r;
        }
        List<Seg> Separator() { row++; return [.. Rainbow("├" + new string('─', width - 2) + "┤", phase * 1.5, 1.0 / width, ConsoleColor.DarkCyan, 0.6, 3)]; }
        IEnumerable<Seg> L(string t) { yield return S(t.PadRight(LabelWidth), ConsoleColor.DarkCyan, Rgb.Hsv(phase * 0.4 + 0.55, 0.45)); }
        IEnumerable<Seg> V(string t, ConsoleColor c = ConsoleColor.White) { yield return S(t, c, Soft); }
        IEnumerable<Seg> C(string t, ConsoleColor c, Rgb rgb) { yield return S(t, c, rgb); }
        IEnumerable<Seg> Gray(string t) { yield return S(t, ConsoleColor.DarkGray, Dim); }
        IEnumerable<Seg> Key(string k) { yield return S($"[{k}]", ConsoleColor.White, White); }
        IEnumerable<Seg> Ok(string t) { yield return S(t, ConsoleColor.Green, Good); }
        IEnumerable<Seg> Careful(string t) { yield return S(t, ConsoleColor.Yellow, Warn); }

        // top border: ┌─ ✺ paperwasp TITLE ✺ ────── ● running · 2h14m ─┐
        var title = $" ☼ paperwasp {Title} ☼ ";
        var (badge, badgeColor, badgeRgb) = Finished is { } fin
            ? ($"■ {fin}", fin == "completed" ? ConsoleColor.Green : ConsoleColor.Yellow, fin == "completed" ? Good : Warn)
            : State switch
            {
                RunState.Paused => ("|| paused", ConsoleColor.Yellow, Warn),
                RunState.Pausing => ("» pausing after this page", ConsoleColor.Yellow, Warn),
                RunState.Stopping => ("» stopping after this page", ConsoleColor.Yellow, Warn),
                _ => (tick / 4 % 2 == 0 ? "● running" : "○ running", ConsoleColor.Green, Good),
            };
        var right = $" {badge} · {Dur(now - Started)} ";
        var fill = Math.Max(0, width - 4 - title.Length - right.Length);
        lines.Add([.. Rainbow("┌─", phase, 0.01, ConsoleColor.DarkCyan), .. Rainbow(title, -phase * 2, 0.04, ConsoleColor.White, 0.7, 1),
            .. BeeSwarm.RenderBorderRail(fill, tick, active: Finished is null, paused: State == RunState.Paused, phase + 0.1, 0.012, reverse: false, Psychedelic),
            S($" {badge}", badgeColor, badgeRgb), S($" · {Dur(now - Started)} ", ConsoleColor.Gray, White),
            .. Rainbow("─┐", phase + 0.1 + fill * 0.012, 0.01, ConsoleColor.DarkCyan)]);

        // 1 the big bar: percent, bar, "8,964 of 17,890 topic pages done"
        var (done, total) = Progress;
        var frac = total > 0 ? (double)done / total : 0;
        var pct = $"{F(frac * 100, "0.0").PadLeft(5)}%  ";
        var count = $"  {done:N0} of {total:N0} {WhatIsCounted()} done";
        var barW = Math.Max(10, inner - pct.Length - count.Length);
        var full = (int)Math.Floor(Math.Clamp(frac, 0, 1) * barW);
        lines.Add(Row(V(pct), Rainbow(new string('█', full), -phase * 3, 1.0 / Math.Max(1, barW), ConsoleColor.Green, 1, 1),
            Gray(new string('░', barW - full)), V(count)));

        // 2 when it will be done (and, with several kinds of page, how each stands)
        var when = new List<Seg>();
        if (Finished is not null)
            when.AddRange(Finished == "completed" ? Ok("√ finished: nothing left to fetch")
                : Careful("stopped safely: everything fetched so far is kept · the same command carries on from here"));
        else if (State == RunState.Paused)
            when.AddRange(Careful("on hold while paused · the time left doesn't count the pause"));
        else if (Eta(now) is { } e)
        {
            when.AddRange(V($"about {Dur(e)} to go"));
            when.AddRange(Gray(" · should be done around "));
            when.AddRange(C(Finish(now, e), ConsoleColor.Cyan, Rgb.Hsv(phase + 0.5, 0.55)));
        }
        else when.AddRange(Gray("working out how long it will take…"));
        var kindsShown = ShownKinds();
        if (kindsShown.Count > 1)
        {
            when.AddRange(Gray("     "));
            foreach (var (k, c) in kindsShown)
            {
                var all = c.Done + c.Pending + c.Failed;
                when.AddRange(C(QueueLabel(k) + " ", ConsoleColor.Cyan, Rgb.Hsv(0.5 + k.Length * 0.03, 0.5)));
                when.AddRange(V($"{c.Done:N0}/{all:N0}"));
                if (c.Pending == 0 && c.Failed == 0) when.AddRange(Ok(" √"));
                if (c.Failed > 0) when.AddRange(C($" ×{c.Failed}", ConsoleColor.Red, Bad));
                when.AddRange(Gray("   "));
            }
        }
        lines.Add(Row(when));

        lines.Add(Separator());

        // 4 now: the countdown to the next page, the page being fetched, or the pause
        var spin = "|/-\\"[tick % 4];
        var url = Shorten(CurrentUrl ?? "", shortenBase);
        var what = Describe(Current);
        var nowRow = new List<Seg>(L("now"));
        if (Finished is not null)
            nowRow.AddRange(Gray("nothing: the run has ended"));
        else if (State == RunState.Paused)
            nowRow.AddRange([.. Careful($"|| paused{(Pauses.Count > 0 ? $" for {Dur(now - Pauses[^1].From)}" : "")}"),
                .. Gray(" · nothing is being sent; press P to carry on")]);
        else if (Phase == FetchPhase.Waiting && WaitUntil is { } wu)
        {
            var left = Math.Max(0, (wu - now).TotalSeconds);
            const int cells = 10;
            var gone = Math.Clamp(WaitTotal > 0 ? (int)Math.Round(cells * (1 - left / WaitTotal)) : cells, 0, cells);
            nowRow.AddRange([.. V($"next: {what} in "), S(left >= 90 ? Dur(TimeSpan.FromSeconds(left)) : F(left, "0.0") + "s ",
                ConsoleColor.Cyan, Rgb.Hsv(phase + 0.55, 0.6)),
                .. Rainbow(new string('█', gone), 0.5 + phase * 0.5, 0.02, ConsoleColor.Cyan, 0.8, 1), .. Gray(new string('░', cells - gone)),
                .. WaitWhy is "pacing" or null ? [] : Careful($"  ({WaitWhy})"), .. Gray("   " + url)]);
        }
        else if (Phase == FetchPhase.Sending)
            nowRow.AddRange([S($"{spin} fetching ", ConsoleColor.Cyan, Rgb.Hsv(0.5 + phase, 0.7)), S(what, ConsoleColor.White, White),
                .. Gray(SendingSince is { } ss ? $"  {F((now - ss).TotalSeconds, "0.0")}s" : ""), .. Gray("   " + url)]);
        else
            nowRow.AddRange(Gray("getting ready"));
        lines.Add(Row(nowRow));

        // 5 health: one plain sentence when nothing is wrong, else what and how many
        var health = new List<Seg>(L("health"));
        var outcomes = Queue?.Outcomes ?? new Dictionary<string, int>();
        var problems = new (int N, string Text, bool Serious)[]
        {
            (Classes.GetValueOrDefault(RClass.NotFound), "not found (deleted or hidden: normal)", false),
            (Classes.GetValueOrDefault(RClass.Transient), "server hiccups (tried again)", false),
            (outcomes.GetValueOrDefault("set_aside"), "set aside to try again later", false),
            (outcomes.GetValueOrDefault("relogin"), "logged in again", false),
            (Classes.GetValueOrDefault(RClass.Unexpected), "pages that looked wrong (kept; see the log)", true),
            (outcomes.GetValueOrDefault(QStatus.Failed), "given up", true),
            (Classes.GetValueOrDefault(RClass.Blocked), "blocked", true),
        };
        if (Requests == 0) health.AddRange(Gray("no pages yet"));
        else if (problems.All(p => p.N == 0))
            health.AddRange([.. Ok("√ all good"), .. Gray($": all {Requests:N0} pages this run came back fine")]);
        else
        {
            health.AddRange(Ok($"√ {Classes.GetValueOrDefault(RClass.Valid):N0} fine"));
            foreach (var (n, text, serious) in problems.Where(p => p.N > 0))
                health.AddRange(C($"   {(serious ? "×" : "!")} {n:N0} {text}", serious ? ConsoleColor.Red : ConsoleColor.Yellow, serious ? Bad : Warn));
        }
        lines.Add(Row(health));

        // 6 the last pages, one dot each, newest on the right
        const string legend = "  ● fine ● not found ● retried ● problem";
        var dotsW = Math.Max(10, inner - LabelWidth - legend.Length - 2);
        var last = Recent.Skip(Math.Max(0, Recent.Count - dotsW)).ToList();
        var dots = new List<Seg>(L($"last {Math.Min(Recent.Count, dotsW)}".PadRight(LabelWidth)[..LabelWidth]));
        for (var i = 0; i < last.Count; i++)
            dots.Add(last[i] switch
            {
                PageMark.Fine => S("●", ConsoleColor.Cyan, Cool(phase, i, last.Count)),
                PageMark.Missing => S("●", ConsoleColor.Yellow, Warn),
                PageMark.Retried => S("●", ConsoleColor.Magenta, Retry),
                _ => S("●", ConsoleColor.Red, Bad),
            });
        dots.Add(new(new string(' ', dotsW - last.Count + 2)));
        dots.AddRange([S("  ●", ConsoleColor.Cyan, Cool(phase, 0, 1)), .. Gray(" fine "), S("●", ConsoleColor.Yellow, Warn), .. Gray(" not found "),
            S("●", ConsoleColor.Magenta, Retry), .. Gray(" retried "), S("●", ConsoleColor.Red, Bad), .. Gray(" problem")]);
        lines.Add(Row(dots));

        // 7 server: how fast it answers, and whether we are going easier on it
        var srv = new List<Seg>(L("server"));
        if (ServerTimes.Count == 0) srv.AddRange(Gray("no answers yet"));
        else
        {
            var typical = Percentile(ServerTimes.TakeLast(20).ToList(), 0.5);
            var speed = Speed(typical);
            srv.AddRange(speed == "quick" ? Ok(speed) : Careful(speed));
            srv.AddRange(V($", about {F(typical, "0.0#")}s a page"));
        }
        if (PaceMultiplier > 1 + 1e-9)
            srv.AddRange(Careful($" · going easier on it: {F(MinGap * PaceMultiplier, "0.#")}–{F(MaxGap * PaceMultiplier, "0.#")}s pauses " +
                "instead of " + $"{F(MinGap, "0.#")}–{F(MaxGap, "0.#")}s (back to normal by itself)"));
        else
            srv.AddRange(Gray($" · normal pace: {F(MinGap, "0.#")}–{F(MaxGap, "0.#")}s pause between pages"));
        lines.Add(Row(srv));

        // 8 this run
        var active = Active(now);
        var perHour = active.TotalHours > 0 ? Requests / active.TotalHours : 0;
        var run = new List<Seg>(L("this run"));
        run.AddRange(V($"{Requests:N0} pages"));
        run.AddRange(Gray($" · about {F(perHour, "0")} an hour · {Size(Bytes)} · started {Started.ToLocalTime().ToString("ddd HH:mm", CultureInfo.InvariantCulture)}"));
        var paused = PausedTime(now);
        if (paused > TimeSpan.Zero) run.AddRange(Gray($" · paused {Dur(paused)} in all"));
        lines.Add(Row(run));

        // 9 the last thing that went wrong (stays put while the log scrolls)
        var issue = new List<Seg>(L("last issue"));
        if (LastIssue is { } li)
        {
            issue.AddRange(Gray(li.At.ToLocalTime().ToString("HH:mm ", CultureInfo.InvariantCulture)));
            issue.AddRange(Careful(shortenBase is null ? li.Text : li.Text.Replace(shortenBase, "", StringComparison.Ordinal)));
            if (Issues > 1) issue.AddRange(Gray($"  ({Issues} so far; see the log)"));
        }
        else issue.AddRange(Gray("none"));
        lines.Add(Row(issue));

        lines.Add(Separator());

        // 11 keys
        var keys = new List<Seg>();
        if (Finished is not null)
            keys.AddRange(Gray(Finished == "completed" ? "finished" : "run the same command again to carry on where this stopped"));
        else if (!Controls)
            keys.AddRange(Gray("Ctrl+C stops after the current page · the same command carries on later"));
        else if (State == RunState.Stopping)
            keys.AddRange(Careful("stopping after the current page…   Ctrl+C again quits at once"));
        else if (ConfirmStopUntil is { } cs && cs > now)
            keys.AddRange([.. Careful("stop the run? "), .. Key("S"), .. V(" again to stop   any other key cancels"),
                .. Gray("   (the same command carries on later)")]);
        else
        {
            keys.AddRange(Key("P"));
            keys.AddRange(V(State is RunState.Paused ? " resume" : State is RunState.Pausing ? " cancel pause" : " pause"));
            keys.AddRange(Gray("     "));
            keys.AddRange(Key("S"));
            keys.AddRange(V(" stop"));
            keys.AddRange(Gray("     both wait for the current page to finish · the same command carries on later"));
        }
        lines.Add(Row(keys));

        lines.Add([.. Rainbow("└" + new string('─', width - 2) + "┘", -phase, 1.0 / width, ConsoleColor.DarkCyan, 0.9, 3)]);
        return lines;
    }

    private const int LabelWidth = 11;

    /// <summary>A cool colour for a fine page: cyan through blue to violet, drifting slowly along the strip.</summary>
    private static Rgb Cool(double phase, int i, int n) => Rgb.Hsv(0.48 + 0.22 * (0.5 + 0.5 * Math.Sin(phase * 0.8 + i * 6.28 / Math.Max(12, n))), 0.7);

    /// <summary>What the big bar counts: "topic pages" when the run works on one kind, else "pages"; requests without a queue.</summary>
    private string WhatIsCounted()
    {
        if (!HasQueue) return "requests";
        var k = ShownKinds();
        return k.Count == 1 ? QueueLabel(k[0].Kind) : "pages";
    }

    /// <summary>The kinds the big bar counts, in queue order.</summary>
    private List<(string Kind, KindProgress C)> ShownKinds()
    {
        if (!HasQueue) return [];
        var bk = Queue!.ByKind!;
        var active = bk.Keys.Where(_activeKinds.Contains).ToHashSet();
        if (active.Count == 0) active = [.. bk.Keys];
        return [.. QueueOrder.Concat(bk.Keys.Except(QueueOrder)).Where(k => active.Contains(k) && bk.ContainsKey(k))
            .Select(k => (k, bk[k])).Where(x => x.Item2.Done + x.Item2.Pending + x.Item2.Failed > 0)];
    }

    public static string Shorten(string url, string? baseUrl) =>
        baseUrl is not null && url.StartsWith(baseUrl, StringComparison.Ordinal) ? (url.Length == baseUrl.Length ? "/ (board index)" : url[baseUrl.Length..]) : url;

    private static readonly Regex Http = new(@"^(GET|POST) (\S+) -> (\d+) (\d+) B ([\d.]+) s(?: \[new connection [\d.]+ s\])? \((\w+): (.*)\)$", RegexOptions.Compiled);

    /// <summary>
    /// A log line as coloured segments: time, level, and for request lines method, path, status, size, time and class.
    /// With a <paramref name="hue"/> (psychedelic), the arrow and path take that hue: each line a step further round.
    /// </summary>
    public static List<Seg> FormatLog(DateTimeOffset at, LogLevel level, string message, string? shortenBase, double? hue = null)
    {
        Rgb? H(double off, double sat) => hue is { } h && Psychedelic ? Rgb.Hsv(h + off, sat) : null;
        var line = new List<Seg> { new(at.ToLocalTime().ToString("HH:mm:ss ", CultureInfo.InvariantCulture), ConsoleColor.DarkGray, H(0.5, 0.3)) };
        var m = Http.Match(message);
        if (m.Success)
        {
            var status = int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture);
            var cls = m.Groups[6].Value;
            var reason = m.Groups[7].Value;
            line.Add(new(m.Groups[1].Value == "POST" ? "↑ POST " : "↓ GET  ", ConsoleColor.Cyan, H(0.25, 0.8)));
            line.Add(new(Shorten(m.Groups[2].Value, shortenBase), ConsoleColor.White, H(0, 0.45)));
            line.Add(new($"  {status}", status switch { 0 => ConsoleColor.Red, < 300 => ConsoleColor.Green, < 400 => ConsoleColor.Cyan, < 500 => ConsoleColor.Yellow, _ => ConsoleColor.Red }));
            line.Add(new($"  {Size(long.Parse(m.Groups[4].Value, CultureInfo.InvariantCulture))}  {m.Groups[5].Value}s  ", ConsoleColor.DarkGray, H(0.6, 0.25)));
            line.Add(new(cls, cls switch
            {
                "valid" => ConsoleColor.Green, "not_found" or "guest" or "transient" => ConsoleColor.Yellow,
                "unexpected" => ConsoleColor.Magenta, _ => ConsoleColor.Red,
            }));
            if (reason != "ok") line.Add(new($" ({reason})", ConsoleColor.DarkGray));
            return line;
        }
        line.Add(level switch
        {
            LogLevel.Error => new("× " + message, ConsoleColor.Red),
            LogLevel.Warn => new("! " + message, ConsoleColor.Yellow),
            LogLevel.Debug => new("  " + message, ConsoleColor.DarkGray),
            _ => new("  " + message, ConsoleColor.Gray, H(0.1, 0.2)),
        });
        return line;
    }

    public static string Plain(IEnumerable<Seg> segs) => string.Concat(segs.Select(s => s.Text));

    /// <summary>SGR colour code for a console colour.</summary>
    public static int Sgr(ConsoleColor c) => c switch
    {
        ConsoleColor.Black => 30, ConsoleColor.DarkRed => 31, ConsoleColor.DarkGreen => 32, ConsoleColor.DarkYellow => 33,
        ConsoleColor.DarkBlue => 34, ConsoleColor.DarkMagenta => 35, ConsoleColor.DarkCyan => 36, ConsoleColor.Gray => 37,
        ConsoleColor.DarkGray => 90, ConsoleColor.Red => 91, ConsoleColor.Green => 92, ConsoleColor.Yellow => 93,
        ConsoleColor.Blue => 94, ConsoleColor.Magenta => 95, ConsoleColor.Cyan => 96, _ => 97,
    };

    /// <summary>One line as ANSI text: a colour code only where the colour changes, reset and erase-to-end at the end.</summary>
    public static void Ansi(StringBuilder sb, IEnumerable<Seg> segs)
    {
        (ConsoleColor, Rgb?)? cur = null;
        foreach (var s in segs)
        {
            if (s.Text.Length == 0) continue;
            if (cur != (s.Color, s.Fg))
            {
                sb.Append("\x1b[");
                if (s.Fg is { } c) sb.Append("38;2;").Append(c.R).Append(';').Append(c.G).Append(';').Append(c.B);
                else sb.Append(Sgr(s.Color).ToString(CultureInfo.InvariantCulture));
                sb.Append('m');
                cur = (s.Color, s.Fg);
            }
            sb.Append(s.Text);
        }
        sb.Append("\x1b[0m\x1b[K\n");
    }

    /// <summary>
    /// A whole frame as one string: move up over the previous panel, print any log lines in its place, then the panel.
    /// Nothing is blanked first; every line overwrites in place and erases its own tail, so there is nothing to flicker.
    /// The cursor ends just below the panel.
    /// </summary>
    public static string Frame(int previousHeight, IEnumerable<List<Seg>> logLines, IReadOnlyList<List<Seg>> panel)
    {
        var sb = new StringBuilder(8192);
        if (previousHeight > 0) sb.Append("\x1b[").Append(previousHeight.ToString(CultureInfo.InvariantCulture)).Append('A');
        sb.Append('\r');
        foreach (var l in logLines) Ansi(sb, l);
        foreach (var l in panel) Ansi(sb, l);
        return sb.ToString();
    }
}

/// <summary>
/// The run's keys: P pauses or resumes (between pages), S twice stops after the current page. Separate from the
/// console so it can be tested.
/// </summary>
public static class RunKeys
{
    public static readonly TimeSpan ConfirmWindow = TimeSpan.FromSeconds(4);

    /// <summary>Applies one key; returns a line for the log, or null.</summary>
    public static string? Handle(ConsoleKey key, DateTimeOffset now, LiveModel model, IRunControl run)
    {
        if (run.StopRequested || model.Finished is not null) return null;
        var confirming = model.ConfirmStopUntil is { } until && until > now;
        model.ConfirmStopUntil = null;
        switch (key)
        {
            case ConsoleKey.S or ConsoleKey.Q:
                if (!confirming)
                {
                    model.ConfirmStopUntil = now + ConfirmWindow;
                    return null;
                }
                run.RequestStop();
                return "stop requested: stopping after the current page";
            case ConsoleKey.P or ConsoleKey.Spacebar when !confirming:
                if (run.PauseRequested)
                {
                    var holding = run.IsPaused;
                    run.SetPaused(false);
                    return holding ? null : "pause cancelled"; // the runner logs "resumed" itself
                }
                run.SetPaused(true);
                return "pause requested: holding after the current page";
            default:
                return null; // any other key cancels a pending stop
        }
    }

    public static RunState StateOf(IRunControl run) =>
        run.StopRequested ? RunState.Stopping : run.IsPaused ? RunState.Paused : run.PauseRequested ? RunState.Pausing : RunState.Running;
}

/// <summary>
/// Draws a LiveModel as a panel pinned under the scrolling log, redrawn about 7 times a second (countdown, spinner,
/// colour drift). Each redraw is one ANSI frame written in a single call (no blanking, no per-segment colour calls),
/// and an unchanged frame isn't written at all. Used only on a real colour console; piped output keeps the plain log.
/// With a run attached and keyboard input, P and S control the run.
/// </summary>
public sealed class LiveConsole : IDisposable
{
    private readonly object _lock = new();
    private readonly LiveModel _model;
    private readonly string _base;
    private readonly Timer _timer;
    private readonly Stream _out;
    private readonly uint? _oldMode;
    private int _panelHeight;
    private string? _lastFrame;
    private int _tick;
    private int _logLines;
    private volatile bool _disposed;
    private IRunControl? _run;
    private Thread? _keys;

    public LiveModel Model => _model;

    public LiveConsole(LiveModel model, string baseUrl)
    {
        _model = model;
        _base = baseUrl;
        _oldMode = Vt.Enable();
        Console.Out.Flush();
        _out = Console.OpenStandardOutput();
        Emit("\x1b[?25l"); // hide the cursor
        _timer = new Timer(_ => Redraw(), null, 150, 150);
    }

    /// <summary>True when stdout is a real console with colour allowed and ANSI sequences work.</summary>
    public static bool Available => ColorConsole.Enabled && !Console.IsOutputRedirected && Vt.Supported();

    /// <summary>Lets the keys control this run (only when input is a real keyboard).</summary>
    public void Attach(IRunControl run)
    {
        lock (_lock) _run = run;
        if (Console.IsInputRedirected) return;
        try { while (Console.KeyAvailable) Console.ReadKey(intercept: true); } // drop keys typed before the run
        catch (InvalidOperationException) { return; }
        lock (_lock) _model.Controls = true;
        _keys = new Thread(KeyLoop) { IsBackground = true, Name = "paperwasp keys" };
        _keys.Start();
    }

    private void KeyLoop()
    {
        while (!_disposed)
        {
            ConsoleKeyInfo k;
            try
            {
                if (!Console.KeyAvailable) { Thread.Sleep(50); continue; }
                k = Console.ReadKey(intercept: true);
            }
            catch (InvalidOperationException) { return; }
            catch (IOException) { return; }
            string? said;
            lock (_lock)
            {
                if (_disposed || _run is null) return;
                said = RunKeys.Handle(k.Key, DateTimeOffset.UtcNow, _model, _run);
            }
            if (said is not null) Log(LogLevel.Info, said);
            else Redraw();
        }
    }

    public void Log(LogLevel level, string message)
    {
        lock (_lock)
        {
            if (_disposed) { Console.WriteLine(message); return; }
            if (level >= LogLevel.Warn) _model.Issue(DateTimeOffset.UtcNow, message);
            _logLines++;
            Draw([LiveModel.FormatLog(DateTimeOffset.Now, level, message, _base, _logLines * 0.045)], force: true);
        }
    }

    public void On(FetchActivity a, double paceMultiplier)
    {
        lock (_lock)
        {
            _model.SetPace(paceMultiplier);
            _model.On(a, DateTimeOffset.UtcNow);
        }
        Redraw();
    }

    public void On(RunProgress p)
    {
        lock (_lock) _model.Queue = p;
        Redraw();
    }

    private void Redraw()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _tick++;
            Draw([], force: false);
        }
    }

    private static int Width()
    {
        try { return Console.WindowWidth - 1; } catch (IOException) { return 100; }
    }

    /// <summary>Caller holds the lock.</summary>
    private void Draw(List<List<Seg>> logLines, bool force)
    {
        var now = DateTimeOffset.UtcNow;
        if (_run is not null && _model.Finished is null) _model.SetState(RunKeys.StateOf(_run), now);
        var panel = _model.Render(now, Width(), _base, _tick);
        var frame = LiveModel.Frame(_panelHeight, logLines, panel);
        if (!force && frame == _lastFrame) return;
        Emit(frame);
        // the next frame starts by moving up over this panel; after log lines the same sequence redraws it in place
        _lastFrame = logLines.Count == 0 ? frame : LiveModel.Frame(panel.Count, [], panel);
        _panelHeight = panel.Count;
    }

    private void Emit(string s)
    {
        try
        {
            var bytes = Encoding.UTF8.GetBytes(s);
            _out.Write(bytes, 0, bytes.Length); // one write per frame
            _out.Flush();
        }
        catch (IOException) { }
    }

    /// <summary>Leaves the last panel on screen as the run's summary.</summary>
    public void Finish(string status)
    {
        lock (_lock)
        {
            _model.SetState(RunState.Running, DateTimeOffset.UtcNow); // closes an open pause
            _model.Finished = status;
            if (!_disposed) Draw([], force: true);
            _panelHeight = 0; // keep it: nothing moves back over it
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
        }
        _timer.Dispose();
        _keys?.Join(500);
        Emit("\x1b[?25h");
        Vt.Restore(_oldMode);
    }
}

/// <summary>Turns on ANSI escape processing for the Windows console (Windows 10 1511+), and back.</summary>
internal static class Vt
{
    private const int StdOutput = -11;
    private const uint VirtualTerminalProcessing = 0x0004;

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int which);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool GetConsoleMode(IntPtr handle, out uint mode);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool SetConsoleMode(IntPtr handle, uint mode);

    /// <summary>True if the console accepts the ANSI mode (tries it and puts the old mode back).</summary>
    public static bool Supported()
    {
        if (Enable() is not { } old) return false;
        Restore(old);
        return true;
    }

    /// <summary>Enables ANSI processing; returns the previous mode, or null if it can't be enabled. Terminals on Linux and
    /// macOS understand ANSI already (0 is returned and Restore does nothing).</summary>
    public static uint? Enable()
    {
        if (!OperatingSystem.IsWindows()) return Console.IsOutputRedirected ? null : 0u;
        var h = GetStdHandle(StdOutput);
        if (!GetConsoleMode(h, out var mode)) return null;
        if ((mode & VirtualTerminalProcessing) != 0) return mode;
        return SetConsoleMode(h, mode | VirtualTerminalProcessing) ? mode : null;
    }

    public static void Restore(uint? mode)
    {
        if (!OperatingSystem.IsWindows()) return;
        if (mode is { } m) SetConsoleMode(GetStdHandle(StdOutput), m);
    }
}
