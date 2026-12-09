using Paperwasp.Cli;
using Paperwasp.Cli.Menu;

namespace Paperwasp.Tests;

[Collection("menu theme")] // MenuView.Psychedelic is static
public class MenuTests
{
    private static ConsoleKeyInfo Key(ConsoleKey k, char c = '\0', bool ctrl = false) => new(c, k, false, false, ctrl);
    private static readonly MenuView.Info Info = new("1.0.0", @"C:\paperwasp\config.toml", @"D:\paperwasp-data", TestKit.Base);
    private static readonly ArchiveSummary Sum = new(16826, 2257, 354, 274, 17540, 4, "crawl-listings", "completed", false);

    private static BufferScreen Draw(MenuModel m, bool psy, double t = 0, ArchiveSummary? sum = null, int w = 80, int h = 25)
    {
        var old = MenuView.Psychedelic;
        MenuView.Psychedelic = psy;
        try
        {
            var s = new BufferScreen(w, h);
            MenuView.Render(s, m, new DateTime(2026, 12, 6, 14, 3, 27), Info, sum, t);
            return s;
        }
        finally { MenuView.Psychedelic = old; }
    }

    [Fact]
    public void Arrows_digits_enter_and_quit()
    {
        var m = MenuModel.Default();
        Assert.Equal('1', m.Items[m.Selected].Key);
        m.Handle(Key(ConsoleKey.DownArrow));
        Assert.Equal('2', m.Items[m.Selected].Key);
        m.Handle(Key(ConsoleKey.UpArrow));
        m.Handle(Key(ConsoleKey.UpArrow)); // wraps to the bottom
        Assert.Equal('Q', m.Items[m.Selected].Key);
        var run = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.D1, '1')));
        Assert.Equal(["doctor"], run.Item.Command!);
        Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.Enter)));
        Assert.IsType<MenuAction.Quit>(m.Handle(Key(ConsoleKey.Escape)));
        Assert.IsType<MenuAction.Quit>(m.Handle(Key(ConsoleKey.F10)));
        Assert.IsType<MenuAction.Quit>(m.Handle(Key(ConsoleKey.Q, 'q')));
        Assert.IsType<MenuAction.Quit>(m.Handle(Key(ConsoleKey.C, '\u0003', ctrl: true)));
    }

    [Fact]
    public void Crawl_submenu_opens_runs_and_backs_out()
    {
        var m = MenuModel.Default();
        Assert.IsType<MenuAction.None>(m.Handle(Key(ConsoleKey.D5, '5')));
        Assert.Equal(2, m.Levels.Count);
        Assert.Equal("Crawl", m.Current.Title);
        var listings = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.D1, '1')));
        Assert.Equal(["crawl", "--listings"], listings.Item.Command!);
        Assert.True(listings.Item.Networked);
        var topics = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.D2, '2')));
        Assert.Equal(["crawl", "--topics"], topics.Item.Command!);
        Assert.True(topics.Item.Networked);
        var members = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.D3, '3')));
        Assert.Equal(["crawl", "--members"], members.Item.Command!);
        var dry = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.D5, '5')));
        Assert.Equal(["crawl", "--topics", "--dry-run"], dry.Item.Command!);
        Assert.False(dry.Item.Networked);
        // Esc backs out of the sub-menu instead of quitting; Q inside a sub-menu isn't "quit"
        Assert.IsType<MenuAction.None>(m.Handle(Key(ConsoleKey.Escape)));
        Assert.Single(m.Levels);
        Assert.Equal('5', m.Items[m.Selected].Key);
        m.Handle(Key(ConsoleKey.RightArrow));
        Assert.Equal(2, m.Levels.Count);
        m.Handle(Key(ConsoleKey.LeftArrow));
        Assert.Single(m.Levels);
    }

    [Fact]
    public void Every_networked_command_is_marked_and_dry_runs_and_reports_are_not()
    {
        static IEnumerable<MenuItem> All(IEnumerable<MenuItem> items) => items.SelectMany(i => new[] { i }.Concat(All(i.Children ?? [])));
        var items = All(MenuModel.Default().Items).Where(i => i.Command is not null).ToList();
        foreach (var it in items)
        {
            var cmd = it.Command!;
            var net = cmd[0] is "login-test" or "recon" or "crawl" or "sync" or "mirror" && !cmd.Contains("--dry-run") && !cmd.Contains("--reconcile") && !cmd.Contains("--pages-only");
            Assert.True(net == it.Networked, string.Join(' ', cmd));
        }
        Assert.Contains(items, i => i.Command!.SequenceEqual(["verify"]));
        Assert.Contains(items, i => i.Command!.SequenceEqual(["stats"]));
        Assert.Contains(items, i => i.Command!.SequenceEqual(["reparse", "--twice"]));
    }

    [Fact]
    public void Digits_and_letters_run_entries_or_open_sub_menus()
    {
        var m = MenuModel.Default();
        Assert.IsType<MenuAction.None>(m.Handle(Key(ConsoleKey.D8, '8')));
        Assert.Equal(2, m.Levels.Count); // Mirror opens its sub-menu
        m.Handle(Key(ConsoleKey.Escape));
        var reader = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.R, 'r')));
        Assert.Equal(["serve"], reader.Item.Command!);
        var login = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.D3, '3')));
        Assert.Equal(["login-test"], login.Item.Command!);
        var recon = Assert.IsType<MenuAction.Run>(m.Handle(Key(ConsoleKey.D4, '4')));
        Assert.Equal(["recon"], recon.Item.Command!);
    }

    [Fact]
    public void Renders_the_desktop_logo_window_clock_and_status_line()
    {
        var s = Draw(MenuModel.Default(), psy: false, sum: Sum);
        Assert.Contains("Sun 06 Dec 2026  14:03:27", s.Row(0));
        Assert.Contains("F10", s.Row(0));
        Assert.Contains(MenuView.Logo("PAPERWASP")[0], s.Row(2));
        Assert.Contains("╡ Main menu ╞", s.Text);
        Assert.Contains("1  Doctor", s.Text);
        Assert.Contains("5  Crawl", s.Text);
        Assert.Contains("8  Mirror", s.Text);
        Assert.Contains("net", s.Text);
        Assert.Contains("16,826 topics", s.Row(8));
        Assert.Contains("274/17,540", s.Row(8));
        Assert.Contains("F1 Help", s.Row(24));
        Assert.Contains("Check config", s.Row(24));
        Assert.Equal(ConsoleColor.DarkBlue, s.BgAt(0, 5)); // blue desktop
        Assert.Equal('░', s.CharAt(0, 5));
        Assert.Null(s.BrgbAt(0, 5)); // calm: no 24-bit layer
        // the shadow darkens the desktop to the right of the window
        var row = s.Row(12);
        var right = row.LastIndexOf('║');
        Assert.Equal(ConsoleColor.Black, s.BgAt(right + 1, 12));
        // the window fits between the summary line and the status line at 80×25
        Assert.DoesNotContain("╔", s.Row(8));
        Assert.Contains("╚", s.Row(22));
    }

    [Fact]
    public void An_open_submenu_cascades_from_its_entry()
    {
        var m = MenuModel.Default();
        m.Handle(Key(ConsoleKey.D5, '5'));
        var s = Draw(m, psy: false);
        Assert.Contains("╡ Crawl ╞", s.Text);
        Assert.Contains("1  Listings: all boards", s.Text);
        Assert.Contains("2  Topics: every topic page", s.Text);
        Assert.Contains("8  Topics report", s.Text);
        Assert.Contains("Esc Back", s.Row(24));
        Assert.Contains("Every listing page", s.Row(24));
    }

    [Fact]
    public void Summary_line_fits_and_says_when_there_is_no_archive()
    {
        Assert.Contains("no archive yet", MenuView.SummaryText(null, 76, out _, out _, out _));
        var text = MenuView.SummaryText(Sum, 76, out var at, out var len, out var f);
        Assert.True(text.Length <= 76);
        Assert.Equal(12, len);
        Assert.Equal('[', text[at - 1]);
        Assert.InRange(f, 0.015, 0.016);
        Assert.Equal("▌░░░░░░░░░░░", MenuView.Eighths(274 / 17540.0, 12)); // a small start still shows
        Assert.Equal("██████▌░░░░░", MenuView.Eighths(0.545, 12));
        Assert.Equal("░░░░", MenuView.Eighths(0, 4));
        Assert.Equal("████", MenuView.Eighths(1, 4));
        var wide = MenuView.SummaryText(Sum, 140, out _, out _, out _);
        Assert.Contains("last run #4 crawl-listings completed", wide);
    }

    [Fact]
    public void Psychedelic_theme_paints_a_moving_24_bit_layer_over_the_same_layout()
    {
        var m = MenuModel.Default();
        var a = Draw(m, psy: true, t: 0, sum: Sum);
        var b = Draw(m, psy: true, t: 3, sum: Sum);
        var calm = Draw(m, psy: false, sum: Sum);
        Assert.NotNull(a.BrgbAt(0, 5));   // plasma desktop
        Assert.NotNull(a.FrgbAt(0, 0));   // menu bar
        // same words in the same places as the calm look (the logo has no spaces drawn, and the subtitle and
        // summary sit on dark bands, so compare from the windows down)
        for (var y = 9; y < 25; y++) Assert.Equal(calm.Row(y), a.Row(y));
        Assert.Contains("a polite vespiary archiver", a.Row(7));
        // it moves: the desktop and the window border change colour over time
        Assert.NotEqual(a.BrgbAt(3, 20), b.BrgbAt(3, 20));
        var border = a.Row(9).IndexOf('╔');
        Assert.NotEqual(a.FrgbAt(border + 5, 9), b.FrgbAt(border + 5, 9));
        // the highlighted entry has a gradient background
        var sel = 10; // first entry of the main window
        Assert.NotEqual(a.BrgbAt(border + 4, sel), a.BrgbAt(border + 40, sel));
    }

    [Fact]
    public void Ansi_frames_are_one_string_and_only_carry_changes()
    {
        var m = MenuModel.Default();
        var a = Draw(m, psy: true, t: 0);
        var full = a.AnsiDiff(null);
        Assert.Contains("\x1b[1;1H", full);
        Assert.Contains("38;2;", full);
        Assert.Contains("48;2;", full);
        Assert.Equal("", a.AnsiDiff(a));               // nothing changed: nothing written
        m.Handle(Key(ConsoleKey.DownArrow));
        var moved = Draw(m, psy: true, t: 0);
        var diff = moved.AnsiDiff(a);
        Assert.True(diff.Length > 0 && diff.Length < full.Length / 4);
        var calm = Draw(MenuModel.Default(), psy: false).AnsiDiff(null);
        Assert.DoesNotContain("38;2;", calm);
        Assert.Contains("\x1b[94;44m", calm);          // blue ░ on dark blue
    }

    [Fact]
    public void Help_and_about_popups()
    {
        var m = MenuModel.Default();
        m.Handle(Key(ConsoleKey.F1));
        Assert.Contains("╡ Help ╞", Draw(m, psy: true).Text);
        m.Handle(Key(ConsoleKey.Escape)); // closes the pop-up, doesn't quit
        m.Handle(Key(ConsoleKey.A, 'a'));
        Assert.Contains(@"D:\paperwasp-data", Draw(m, psy: false).Text);
    }

    [Fact]
    public void Too_small_a_window_says_so()
    {
        var s = Draw(MenuModel.Default(), psy: true, w: 60, h: 20);
        Assert.Contains("at least 80×25", s.Row(0));
    }

    [Fact]
    public void Archive_summary_reads_an_archive_and_tolerates_none()
    {
        using var dir = new TempDir();
        Assert.Null(ArchiveSummary.Load(Path.Combine(dir.Path, "missing.sqlite"), 50));
        var path = Path.Combine(dir.Path, "archive.sqlite");
        using (new Paperwasp.Storage.Archive(path)) { }
        var s = ArchiveSummary.Load(path, 50);
        Assert.NotNull(s);
        Assert.Equal(0, s!.Topics);
        Assert.Null(s.LastRunId);
    }

    [Fact]
    public void Progress_bar_rainbow_and_status_writer()
    {
        Assert.Equal("███████████████░░░░░░░░░░░░░░░  50%", ColorConsole.Bar(0.5));
        var r = ColorConsole.Rainbow("abc", 0, 1, 1);
        Assert.StartsWith("\x1b[38;2;255;0;0ma", r);
        Assert.EndsWith("c\x1b[0m", r);
        var old = ColorConsole.Enabled;
        try
        {
            ColorConsole.Enabled = false; // piped output stays plain text
            var sw = new StringWriter();
            var w = new StatusWriter(sw);
            w.WriteLine("  ok   config valid");
            w.WriteLine("plain line");
            w.Flush();
            Assert.Equal($"  ok   config valid{Environment.NewLine}plain line{Environment.NewLine}", sw.ToString());
        }
        finally { ColorConsole.Enabled = old; }
    }

    [Fact]
    public void Flying_bees_animate_on_main_screen_settings_window_and_live_borders()
    {
        var m = MenuModel.Default();
        var s0 = Draw(m, psy: true, t: 0.0, sum: Sum, w: 100, h: 30);
        var s1 = Draw(m, psy: true, t: 1.5, sum: Sum, w: 100, h: 30);
        // Bees have striped half-block bodies (▌ or ▐) and move across the desktop over time
        Assert.True(s0.Text.Contains('▌') || s0.Text.Contains('▐'));
        Assert.NotEqual(s0.Text, s1.Text);

        var cfg = Paperwasp.Config.AppConfig.Parse(TestKit.MinimalToml);
        var items = SettingsCommand.All.Where(it => it.Group == SettingsCommand.Groups[0]).ToList();
        var set0 = new BufferScreen(100, 30);
        var set1 = new BufferScreen(100, 30);
        SettingsCommand.RenderBuffer(set0, @"C:\paperwasp\config.toml", cfg, 0, items, 0, "mirror.live = true", true,
            new DateTime(2026, 12, 6, 14, 3, 27), psy: true, t: 0.0);
        SettingsCommand.RenderBuffer(set1, @"C:\paperwasp\config.toml", cfg, 0, items, 0, "mirror.live = true", true,
            new DateTime(2026, 12, 6, 14, 3, 27), psy: true, t: 1.5);
        Assert.Contains("╡ Settings: Mirror ╞", set0.Text);
        Assert.Contains("mirror.live = true", set0.Text);
        Assert.True(set0.Text.Contains('▌') || set0.Text.Contains('▐'));
        Assert.NotEqual(set0.Text, set1.Text);

        // Border rail bees always match the exact requested width and honour calm mode (no 24-bit Fg)
        foreach (var width in new[] { 0, 5, 10, 25, 80 })
            foreach (var paused in new[] { false, true })
                foreach (var rev in new[] { false, true })
                    foreach (var psy in new[] { false, true })
                    {
                        var segs = BeeSwarm.RenderBorderRail(width, tick: 7, active: true, paused, phase: 0.2, hueStep: 0.02, rev, psy).ToList();
                        Assert.Equal(width, LiveModel.Plain(segs).Length);
                        if (!psy) Assert.All(segs, seg => Assert.Null(seg.Fg));
                    }

        var rail0 = LiveModel.Plain(BeeSwarm.RenderBorderRail(30, tick: 0, active: true, paused: false, 0, 0.02, reverse: false, psy: true));
        var rail5 = LiveModel.Plain(BeeSwarm.RenderBorderRail(30, tick: 5, active: true, paused: false, 0, 0.02, reverse: false, psy: true));
        Assert.Contains("►", rail0);
        Assert.NotEqual(rail0, rail5);
    }
}
