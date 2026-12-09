using Paperwasp.Cli;
using Paperwasp.Cli.Menu;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

/// <summary>
/// The classic Windows console (conhost, Consolas or Lucida Console, no font fallback) draws only the WGL4 set; anything
/// else shows as a box. Everything the panel, the log lines and the menu print must stay inside it.
/// </summary>
[Collection("menu theme")]
public class ConsoleFontTests
{
    private const string Extra =
        "─│┌┐└┘├┤┬┴┼═║╒╓╔╕╖╗╘╙╚╛╜╝╞╟╠╡╢╣╤╥╦╧╨╩╪╫╬▀▄█▌▐░▒▓■□▪▫▬▲►▼◄◊○●◘◙◦☺☻☼♀♂♠♣♥♦♪♫←↑→↓↔↕↨∙√∞∟∩≈≡≤≥⌂⌐⌠⌡–—‘’“”•…‰‹›€™‼ⁿ₧ƒ";

    private static bool Drawable(char c) => c is >= ' ' and <= '~' || c is >= '\u00a0' and <= '\u00ff' || Extra.Contains(c);

    private static void AllDrawable(string text, string where)
    {
        var bad = text.Where(c => c != '\n' && !Drawable(c)).Distinct().ToList();
        Assert.True(bad.Count == 0, $"{where}: the console font can't draw {string.Join(" ", bad.Select(c => $"U+{(int)c:X4} '{c}'"))}");
    }

    [Fact]
    public void Panel_log_and_menu_use_only_characters_the_console_font_has()
    {
        var t0 = new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);
        var m = LiveTests.Sample();
        m.Controls = true;
        m.Issue(t0, "set aside /topic,1.0.html");
        m.Queue = new RunProgress(1, 30, 30, 90, 32, 1_000_000, TimeSpan.FromMinutes(2),
            new Dictionary<string, int> { ["set_aside"] = 1, ["relogin"] = 1, [QStatus.Failed] = 1 }, null,
            new Dictionary<string, KindProgress> { ["board"] = new(5, 0, 0), ["topic"] = new(23, 90, 1) });
        var t = Request.Topic(1);
        foreach (var cls in Enum.GetValues<RClass>())
            m.On(new FetchActivity(FetchPhase.Received, t, "u", Result: new FetchResult
            {
                Request = t, Url = "u", Method = "GET", Status = 200, Headers = new Dictionary<string, string>(), Body = [], Class = cls,
                Reason = "ok", FetchedAt = t0, Duration = 2.0,
            }), t0.AddSeconds(20));
        m.SetPace(2.0);
        var frames = new List<string>();
        void Frame(DateTimeOffset at) { for (var tick = 0; tick < 8; tick++) frames.Add(string.Join("\n", m.Render(at, 140, TestKit.Base, tick).Select(LiveModel.Plain))); }
        Frame(t0.AddSeconds(21));
        m.On(new FetchActivity(FetchPhase.Sending, t, "u"), t0.AddSeconds(22));
        Frame(t0.AddSeconds(22.5));
        m.SetState(RunState.Pausing, t0.AddSeconds(23)); Frame(t0.AddSeconds(23));
        m.SetState(RunState.Paused, t0.AddSeconds(24)); Frame(t0.AddSeconds(30));
        m.SetState(RunState.Stopping, t0.AddSeconds(31)); Frame(t0.AddSeconds(31));
        m.SetState(RunState.Running, t0.AddSeconds(32)); m.ConfirmStopUntil = t0.AddSeconds(40); Frame(t0.AddSeconds(33));
        m.Finished = "interrupted"; Frame(t0.AddSeconds(34));
        m.Finished = "completed"; Frame(t0.AddSeconds(35));
        foreach (var f in frames) AllDrawable(f, "run panel");

        foreach (var level in Enum.GetValues<LogLevel>())
            AllDrawable(LiveModel.Plain(LiveModel.FormatLog(t0, level, "something happened", TestKit.Base)), "log line");
        AllDrawable(LiveModel.Plain(LiveModel.FormatLog(t0, LogLevel.Info, $"POST {TestKit.Base}?action=login2 -> 302 0 B 0.30 s (valid: ok)", TestKit.Base)), "log line");

        foreach (var psy in new[] { true, false })
        {
            var old = MenuView.Psychedelic;
            MenuView.Psychedelic = psy;
            try
            {
                var menu = MenuModel.Default();
                for (var i = 0; i < menu.Items.Count; i++)
                {
                    var s = new BufferScreen(100, 30);
                    MenuView.Render(s, menu, new DateTime(2026, 12, 6, 14, 3, 27),
                        new MenuView.Info("1.0.0", @"C:\paperwasp\config.toml", @"D:\paperwasp-data", TestKit.Base),
                        new ArchiveSummary(16826, 2257, 354, 274, 17540, 4, "crawl-listings", "completed", false), i * 0.7);
                    AllDrawable(s.Text, "menu");
                    menu.Handle(new ConsoleKeyInfo('\0', ConsoleKey.DownArrow, false, false, false));
                }
                var cfg = Paperwasp.Config.AppConfig.Parse(TestKit.MinimalToml);
                for (var g = 0; g < SettingsCommand.Groups.Length; g++)
                {
                    var items = SettingsCommand.All.Where(it => it.Group == SettingsCommand.Groups[g]).ToList();
                    var s = new BufferScreen(100, 30);
                    SettingsCommand.RenderBuffer(s, @"C:\paperwasp\config.toml", cfg, g, items, 0, "saved", true,
                        new DateTime(2026, 12, 6, 14, 3, 27), psy, g * 0.6);
                    AllDrawable(s.Text, "settings");
                }
            }
            finally { MenuView.Psychedelic = old; }
        }
    }
}
