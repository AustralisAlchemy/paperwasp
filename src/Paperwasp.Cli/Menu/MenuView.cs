using System.Globalization;

namespace Paperwasp.Cli.Menu;

/// <summary>
/// Draws the DOS-style desktop: menu bar with clock, block-letter logo, the archive's state, the main window and
/// any open sub-menus, F-key line. Calm: blue desktop in console colours. Psychedelic (default; PAPERWASP_CALM turns
/// it off): the same layout with a 24-bit layer on top: a drifting plasma desktop, a rainbow logo, running-light
/// window borders and gradient bars. t is the animation time in seconds.
/// </summary>
public static class MenuView
{
    public const int MinWidth = 80;
    public const int MinHeight = 25;

    /// <summary>The 24-bit theme; follows the live panel's switch (PAPERWASP_CALM, --plain).</summary>
    public static bool Psychedelic { get; set; } = LiveModel.Psychedelic && ColorConsole.Enabled;

    private const ConsoleColor Desk = ConsoleColor.DarkBlue;
    private const ConsoleColor WinBg = ConsoleColor.Gray;
    private const ConsoleColor WinFg = ConsoleColor.Black;
    private const ConsoleColor BarBg = ConsoleColor.Gray;
    private const int MainWidth = 58;
    private const int SubWidth = 54;

    private static readonly Rgb Ink = new(232, 222, 255);
    private static readonly Rgb Night = new(16, 8, 30);
    private static readonly Rgb Band = new(10, 4, 22);
    private static readonly Rgb Dim = new(105, 92, 135);
    private static readonly Rgb White = new(255, 255, 255);
    private static readonly Rgb Gold = new(255, 232, 110);
    private static readonly Rgb Pink = new(255, 110, 200);

    private static readonly Dictionary<char, string[]> Font = new()
    {
        ['P'] = ["████ ", "█   █", "████ ", "█    ", "█    "],
        ['A'] = [" ███ ", "█   █", "█████", "█   █", "█   █"],
        ['E'] = ["█████", "█    ", "████ ", "█    ", "█████"],
        ['R'] = ["████ ", "█   █", "████ ", "█  █ ", "█   █"],
        ['W'] = ["█   █", "█   █", "█ █ █", "██ ██", "█   █"],
        ['S'] = [" ████", "█    ", " ███ ", "    █", "████ "],
    };

    public static IReadOnlyList<string> Logo(string word) =>
        Enumerable.Range(0, 5).Select(row => string.Join(" ", word.Select(c => Font[c][row]))).ToList();

    public sealed record Info(string Version, string ConfigPath, string DataDir, string Forum);

    public static void Render(BufferScreen s, MenuModel m, DateTime localNow, Info info, ArchiveSummary? summary = null, double t = 0)
    {
        int w = s.Width, h = s.Height;
        var psy = Psychedelic;
        if (w < MinWidth || h < MinHeight)
        {
            s.Fill(0, 0, w, h, ' ', ConsoleColor.Gray, ConsoleColor.Black);
            s.Put(0, 0, $"Make the window at least {MinWidth}×{MinHeight} (now {w}×{h}). Esc quits.", ConsoleColor.Yellow, ConsoleColor.Black);
            return;
        }

        // desktop + flying bees/wasps (drawn behind the logo and windows so text stays crisp)
        s.Fill(0, 1, w, h - 2, '░', ConsoleColor.Blue, Desk);
        if (psy) Plasma(s, 1, h - 2, t);
        BeeSwarm.DrawDesktop(s, 1, h - 2, t, psy, MainWidth);

        MenuBar(s, localNow, psy, t);

        // logo and subtitle
        var logo = Logo("PAPERWASP");
        var lx = (w - logo[0].Length) / 2;
        for (var i = 0; i < logo.Count; i++)
        {
            if (!psy) { s.Put(lx, 2 + i, logo[i], ConsoleColor.Yellow, Desk); continue; }
            for (var j = 0; j < logo[i].Length; j++)
            {
                if (logo[i][j] == ' ') continue;
                // a slow rainbow wave across the letters, a darker glow beneath
                var hue = (lx + j) / 34.0 - t * 0.22 + i * 0.035 + Math.Sin(t * 1.3 + j / 6.0) * 0.04;
                s.Put(lx + j, 2 + i, "█", ConsoleColor.Yellow, Desk, Rgb.Hsv(hue, 0.85, 1), Rgb.Hsv(hue, 0.9, 0.3));
            }
        }
        var sub = $"a polite vespiary archiver · v{info.Version}";
        CentredBand(s, 7, sub, ConsoleColor.White, psy ? (i => Rgb.Hsv(i / (double)sub.Length * 0.6 + t * 0.1, 0.45, 1)) : null);

        SummaryLine(s, 8, summary, psy, t);

        var showPipeline = h >= 27 && summary is not null && (summary.HasCredentials is not null || summary.Topics > 0 || summary.ListingsDone);
        if (showPipeline) PipelineLine(s, 9, summary!, psy, t);

        // main window, then each open sub-menu cascading from its parent's highlighted entry
        var levels = m.Levels;
        var wh = levels[0].Items.Count + 2;
        var wx = (w - MainWidth) / 2;
        var wy = Math.Min(showPipeline ? 10 : 9, h - wh - 2);
        var boxes = new List<(int X, int Y, int W, int H)> { (wx, wy, MainWidth, wh) };
        for (var li = 1; li < levels.Count; li++)
        {
            var (px, py, _, _) = boxes[^1];
            var sh = levels[li].Items.Count + 2;
            var sx = Math.Min(px + 8, w - SubWidth - 3);
            var sy = Math.Clamp(py + 1 + levels[li - 1].Selected, 1, h - sh - 2);
            boxes.Add((sx, sy, SubWidth, sh));
        }
        for (var li = 0; li < levels.Count; li++)
        {
            var (bx, by, bw, bh) = boxes[li];
            DrawLevel(s, levels[li], bx, by, bw, bh, active: li == levels.Count - 1, depth: li, psy, t);
        }

        StatusLine(s, m, psy, t);

        switch (m.Overlay)
        {
            case MenuOverlay.Help: Popup(s, "Help", HelpLines, psy, t); break;
            case MenuOverlay.About:
                Popup(s, "About", [
                    $"Paperwasp {info.Version}", "",
                    $"Forum:  {info.Forum}", $"Config: {info.ConfigPath}", $"Data:   {info.DataDir}", "",
                    "Never touches the forum on its own: every networked",
                    "run shows its plan and waits for you to type yes.",
                ], psy, t);
                break;
            case MenuOverlay.Message: Popup(s, "Not yet", [m.Message], psy, t); break;
        }
    }

    public static readonly string[] HelpLines =
    [
        "↑ ↓ Home End   move the highlight",
        "Enter →        run the entry, or open its sub-menu",
        "1-9, R, A, Q   pick an entry straight away",
        "Esc ← Bksp     back out of a sub-menu",
        "F1             this help",
        "Esc, F10       quit (from the main menu)",
        "",
        "Entries marked net talk to the forum: they print",
        "their plan and request count and wait for you to",
        "type yes. During a run, press P to pause or S twice",
        "to stop after the current page; run it again to",
        "continue. Set PAPERWASP_CALM=1 for the classic look.",
    ];

    // ---- pieces -------------------------------------------------------------------------------------------

    /// <summary>Demo-scene plasma: four sine fields summed, hue quantised so neighbours share colours.</summary>
    internal static void Plasma(BufferScreen s, int top, int rows, double t)
    {
        double cx = s.Width / 2.0, cy = (top + rows) / 2.0;
        t = Math.Floor(t * 4) / 4; // the plasma steps 4 times a second: smaller frames for the console
        for (var y = top; y < top + rows; y++)
            for (var x = 0; x < s.Width; x++)
            {
                var dx = x - cx;
                var dy = (y - cy) * 2.2;
                var v = Math.Sin(x / 7.0 + t * 0.7) + Math.Sin(y / 3.0 - t * 0.5)
                        + Math.Sin((x + y * 2) / 11.0 + t * 0.4) + Math.Sin(Math.Sqrt(dx * dx + dy * dy) / 6.0 - t * 0.9);
                var hue = Math.Round((v / 8.0 + t * 0.02) * 32) / 32;
                var glow = Math.Round((v + 4) / 8 * 4) / 4; // 5 brightness steps
                s.Tint(x, y, Rgb.Hsv(hue + 0.12, 0.8, 0.62), Rgb.Hsv(hue, 0.9, 0.17 + 0.09 * glow));
            }
    }

    private static void MenuBar(BufferScreen s, DateTime localNow, bool psy, double t)
    {
        var w = s.Width;
        Rgb? bar = psy ? new Rgb(34, 10, 58) : null;
        Rgb? ink = psy ? Ink : null;
        Rgb? hot = psy ? Pink : null;
        s.Fill(0, 0, w, 1, ' ', WinFg, BarBg, ink, bar);
        s.Put(1, 0, "≡", ConsoleColor.Red, BarBg, hot, bar);
        const string name = "Paperwasp";
        for (var i = 0; i < name.Length; i++)
            s.Put(3 + i, 0, name[i].ToString(), WinFg, BarBg, psy ? Rgb.Hsv(i / 9.0 - t * 0.3, 0.7, 1) : null, bar);
        s.Put(14, 0, "F1", ConsoleColor.Red, BarBg, hot, bar); s.Put(17, 0, "Help", WinFg, BarBg, ink, bar);
        s.Put(23, 0, "F10", ConsoleColor.Red, BarBg, hot, bar); s.Put(27, 0, "Quit", WinFg, BarBg, ink, bar);
        var clock = localNow.ToString("ddd dd MMM yyyy  HH:mm:ss", CultureInfo.InvariantCulture);
        s.Put(w - clock.Length - 1, 0, clock, WinFg, BarBg, psy ? Rgb.Hsv(t * 0.08, 0.35, 1) : null, bar);
    }

    /// <summary>Centred text on a dark band (psychedelic) or straight on the desktop (calm).</summary>
    private static void CentredBand(BufferScreen s, int y, string text, ConsoleColor calm, Func<int, Rgb>? colour)
    {
        var x = (s.Width - text.Length) / 2;
        if (colour is null) { s.Put(x, y, text, calm, Desk); return; }
        s.Put(x - 1, y, " ", calm, Desk, null, Band);
        s.Put(x + text.Length, y, " ", calm, Desk, null, Band);
        for (var i = 0; i < text.Length; i++) s.Put(x + i, y, text[i].ToString(), calm, Desk, colour(i), Band);
    }

    /// <summary>"16,826 topics · 2,257 posts · 354 members · topic pages ▕██░░▏ 274/17,540 · last run #4 crawl-listings completed".</summary>
    public static string SummaryText(ArchiveSummary? a, int room, out int barAt, out int barLen, out double fraction)
    {
        barAt = -1; barLen = 0; fraction = 0;
        if (a is null || (a.Topics == 0 && a.Posts == 0 && a.Members == 0 && a.LastRunId is null))
            return a?.HasCredentials == false
                ? "no archive yet: start with Credentials (Store), then Login test"
                : "no archive yet: start with Doctor, then Login test";
        static string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);
        var parts = new List<string> { $"{N(a.Topics)} topics", $"{N(a.Posts)} posts", $"{N(a.Members)} members" };
        var text = string.Join(" · ", parts);
        if (a.TopicPagesTotal > 0)
        {
            fraction = Math.Clamp(a.TopicPagesDone / (double)a.TopicPagesTotal, 0, 1);
            const int len = 12;
            var pages = $" · topic pages ";
            var tail = $" {N(a.TopicPagesDone)}/{N(a.TopicPagesTotal)}";
            if ((text + pages + tail).Length + len + 2 > room)
                text = string.Join(" · ", parts.Take(2)); // narrow window: the bar matters more than members
            if ((text + pages + tail).Length + len + 2 <= room)
            {
                barAt = (text + pages).Length + 1;
                barLen = len;
                text += pages + "[" + Eighths(fraction, len) + "]" + tail;
            }
        }
        if (a.LastRunId is { } id)
        {
            var run = $" · last run #{id} {a.LastRunKind} {a.LastRunStatus}";
            if ((text + run).Length <= room) text += run;
            else if ((text + $" · #{id} {a.LastRunStatus}").Length <= room) text += $" · #{id} {a.LastRunStatus}";
        }
        return text.Length <= room ? text : text[..(room - 1)] + "…";
    }

    /// <summary>A bar in half-blocks (the console font has no finer ones), so a small start still shows: 1.6% of 12 cells is "▌░░░░░░░░░░░".</summary>
    public static string Eighths(double fraction, int len)
    {
        var halves = (int)Math.Round(Math.Clamp(fraction, 0, 1) * len * 2);
        if (halves == 0 && fraction > 0) halves = 1;
        var bar = new string('█', halves / 2) + (halves % 2 == 1 ? "▌" : "");
        return bar + new string('░', len - bar.Length);
    }

    private static void SummaryLine(BufferScreen s, int y, ArchiveSummary? a, bool psy, double t)
    {
        var text = SummaryText(a, s.Width - 4, out var barAt, out var barLen, out var fraction);
        var x = (s.Width - text.Length) / 2;
        if (!psy)
        {
            s.Put(x, y, text, ConsoleColor.Cyan, Desk);
            return;
        }
        s.Put(x - 1, y, " " + text + " ", ConsoleColor.Cyan, Desk, new Rgb(150, 235, 255), Band);
        if (barAt < 0) return;
        var full = 0;
        for (var i = 0; i < barLen; i++)
        {
            var filled = s.CharAt(x + barAt + i, y) != '░';
            if (filled) full++;
            var hue = i / (double)barLen * 0.8 - t * 0.25;
            s.Tint(x + barAt + i, y, filled ? Rgb.Hsv(hue, 0.85, 1) : Rgb.Hsv(hue, 0.4, 0.35), null);
        }
        // a spark travelling along the filled part while there's anything left to do
        if (full is > 0 && fraction < 1) s.Tint(x + barAt + (int)(t * 6 % full), y, White, null);
    }

    private static void PipelineLine(BufferScreen s, int y, ArchiveSummary a, bool psy, double t)
    {
        var stages = new List<(string Mark, string Label, int State)>
        {
            (a.HasCredentials == true ? "√" : "○", "Creds", a.HasCredentials == true ? 2 : 0),
            (a.HasSession == true ? "√" : "○", "Session", a.HasSession == true ? 2 : 0),
            (a.ListingsDone ? "√" : a.Topics > 0 ? "●" : "○", "Listings", a.ListingsDone ? 2 : a.Topics > 0 ? 1 : 0),
            (a.TopicsDone ? "√" : a.TopicPagesDone > 0 ? "●" : "○", "Topics", a.TopicsDone ? 2 : a.TopicPagesDone > 0 ? 1 : 0),
            (a.MembersDone ? "√" : a.Members > 0 ? "●" : "○", "Members", a.MembersDone ? 2 : a.Members > 0 ? 1 : 0),
            (a.TopicsDone ? "●" : "○", "Sync", a.TopicsDone ? 1 : 0),
        };
        var parts = stages.Select(st => $"{st.Mark} {st.Label}").ToList();
        var fullText = string.Join(" › ", parts);
        if (fullText.Length > s.Width - 4) return;
        var x = (s.Width - fullText.Length) / 2;
        if (psy) s.Put(x - 1, y, " " + fullText + " ", ConsoleColor.Gray, Desk, Dim, Band);
        else s.Put(x, y, fullText, ConsoleColor.Gray, Desk);
        var pos = x;
        for (var i = 0; i < stages.Count; i++)
        {
            var st = stages[i];
            var seg = parts[i];
            var calmFg = st.State == 2 ? ConsoleColor.Green : st.State == 1 ? ConsoleColor.Yellow : ConsoleColor.DarkGray;
            Rgb? psyFg = psy ? (st.State == 2 ? new Rgb(110, 255, 140) : st.State == 1 ? Gold : Dim) : null;
            if (psy && st.State == 1) psyFg = Rgb.Hsv(0.14 + 0.04 * Math.Sin(t * 3), 0.75, 1);
            s.Put(pos, y, seg, calmFg, Desk, psyFg, psy ? Band : null);
            pos += seg.Length;
            if (i < stages.Count - 1)
            {
                s.Put(pos, y, " › ", ConsoleColor.DarkGray, Desk, psy ? Dim : null, psy ? Band : null);
                pos += 3;
            }
        }
    }

    private static void DrawLevel(BufferScreen s, MenuLevel level, int x, int y, int w, int h, bool active, int depth, bool psy, double t)
    {
        Rgb? bg = psy ? (depth == 0 ? Night : new Rgb(24, 6, 36)) : null;
        s.Window(x, y, w, h, level.Title, WinFg, WinBg, true, psy ? Ink : null, bg);
        if (psy)
        {
            // running lights around the frame; the active window runs faster and brighter
            var cells = BufferScreen.Perimeter(x, y, w, h).ToList();
            for (var k = 0; k < cells.Count; k++)
            {
                var hue = k / (double)cells.Count * 2 + t * (active ? 0.35 : 0.12) + depth * 0.3;
                s.Tint(cells[k].X, cells[k].Y, Rgb.Hsv(hue, 0.85, active ? 1 : 0.6), null);
            }
            var title = $"╡ {level.Title} ╞";
            var tx = x + (w - title.Length) / 2;
            for (var i = 2; i < title.Length - 2; i++) s.Tint(tx + i, y, White, Rgb.Hsv(t * 0.1 + depth * 0.33, 0.8, 0.5));
        }
        for (var i = 0; i < level.Items.Count; i++)
        {
            var it = level.Items[i];
            var row = y + 1 + i;
            var selected = i == level.Selected;
            var lit = selected && active;
            var dimmed = !it.Enabled;
            var fg = dimmed ? ConsoleColor.DarkGray : WinFg;
            var cbg = lit ? ConsoleColor.DarkCyan : selected ? ConsoleColor.DarkGray : WinBg;
            if (lit || selected) fg = ConsoleColor.White;
            var note = !it.Enabled ? $"({it.ComingIn})" : it.IsSubmenu ? "►" : it.Networked ? "net" : "";
            var label = $" {it.Key}  {it.Label}".PadRight(w - 6 - note.Length) + note + " ";
            s.Put(x + 2, row, label, fg, cbg);
            s.Put(x + 3, row, it.Key.ToString(), lit ? ConsoleColor.Yellow : ConsoleColor.Red, cbg);
            if (it.Enabled && it.Networked && !lit) s.Put(x + 2 + label.Length - 4, row, "net", ConsoleColor.DarkMagenta, cbg);
            if (!psy) continue;

            for (var j = 0; j < label.Length; j++)
            {
                var cx = x + 2 + j;
                Rgb rowBg = lit ? Rgb.Hsv(t * 0.15 + j / (double)label.Length * 0.5, 0.75, 0.55)
                    : selected ? new Rgb(60, 40, 90) : bg!.Value;
                Rgb ink = dimmed ? Dim : lit || selected ? White : Ink;
                s.Tint(cx, row, ink, rowBg);
            }
            s.Tint(x + 3, row, lit ? Gold : dimmed ? Dim : Rgb.Hsv(i * 0.083 + t * 0.2, 0.7, 1), null);
            var nx = x + 2 + label.Length - 1 - note.Length;
            if (note.Length > 0 && it.Enabled)
                for (var j = 0; j < note.Length; j++)
                    s.Tint(nx + j, row, it.Networked ? (lit ? Gold : Pink) : Rgb.Hsv(t * 0.3 + j * 0.1, 0.6, 1), null);
        }
    }

    private static void StatusLine(BufferScreen s, MenuModel m, bool psy, double t)
    {
        int w = s.Width, y = s.Height - 1;
        s.Fill(0, y, w, 1, ' ', WinFg, ConsoleColor.DarkCyan);
        var keys = m.Levels.Count > 1
            ? new[] { ("F1", "Help"), ("↑↓", "Move"), ("Enter", "Run"), ("Esc", "Back") }
            : new[] { ("F1", "Help"), ("↑↓", "Move"), ("Enter", "Run"), ("1-9", "Pick"), ("Esc", "Quit") };
        var x = 1;
        foreach (var (k, label) in keys)
        {
            s.Put(x, y, k, ConsoleColor.Yellow, ConsoleColor.DarkCyan); x += k.Length + 1;
            s.Put(x, y, label, ConsoleColor.White, ConsoleColor.DarkCyan); x += label.Length + 2;
        }
        s.Put(x, y, "│ ", ConsoleColor.White, ConsoleColor.DarkCyan);
        var desc = m.Items[m.Selected].Description;
        var room = w - x - 3;
        s.Put(x + 2, y, desc.Length > room ? desc[..(room - 1)] + "…" : desc, ConsoleColor.White, ConsoleColor.DarkCyan);
        if (!psy) return;
        for (var i = 0; i < w; i++)
        {
            var isKey = s.FgAt(i, y) == ConsoleColor.Yellow;
            s.Tint(i, y, isKey ? Gold : White, Rgb.Hsv(i / (double)w * 0.9 + t * 0.05, 0.7, 0.32));
        }
    }

    private static void Popup(BufferScreen s, string title, IReadOnlyList<string> lines, bool psy, double t)
    {
        var inner = Math.Max(lines.Max(l => l.Length), 30);
        var pw = Math.Min(inner + 6, s.Width - 4);
        var ph = lines.Count + 5;
        var px = (s.Width - pw) / 2;
        var py = Math.Max(1, (s.Height - ph) / 2);
        Rgb? bg = psy ? new Rgb(52, 0, 46) : null;
        s.Window(px, py, pw, ph, title, ConsoleColor.White, ConsoleColor.DarkRed, true, psy ? White : null, bg);
        if (psy)
        {
            var cells = BufferScreen.Perimeter(px, py, pw, ph).ToList();
            for (var k = 0; k < cells.Count; k++) s.Tint(cells[k].X, cells[k].Y, Rgb.Hsv(k / (double)cells.Count * 3 - t * 0.5, 0.8, 1), null);
        }
        for (var i = 0; i < lines.Count; i++) s.Put(px + 3, py + 2 + i, lines[i], ConsoleColor.White, ConsoleColor.DarkRed, psy ? Ink : null, bg);
        const string any = "press any key";
        var ax = px + (pw - any.Length) / 2;
        for (var i = 0; i < any.Length; i++)
            s.Put(ax + i, py + ph - 2, any[i].ToString(), ConsoleColor.Yellow, ConsoleColor.DarkRed,
                psy ? Rgb.Hsv(i / 13.0 + t * 0.4, 0.6, 1) : null, bg);
    }
}
