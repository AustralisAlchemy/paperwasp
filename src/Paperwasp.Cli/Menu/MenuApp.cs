namespace Paperwasp.Cli.Menu;

/// <summary>
/// The interactive loop: draws (animated ~8 frames a second in the psychedelic theme, else once a second for the
/// clock), handles keys, runs commands, and reloads the archive summary after each one.
/// </summary>
public static class MenuApp
{
    private const int FrameMs = 125;

    /// <param name="loadInfo">Re-read after every command (set-data-dir can change the data folder).</param>
    public static int Run(Func<MenuView.Info> loadInfo, Func<string[], int> runCommand, Func<ArchiveSummary?>? loadSummary = null)
    {
        var info = loadInfo();
        var model = MenuModel.Default();
        using var screen = new ConsoleScreen();
        if (!screen.Ansi) MenuView.Psychedelic = false; // 24-bit colour needs ANSI support
        var animate = MenuView.Psychedelic;
        var summary = loadSummary?.Invoke();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var savedCtrlC = Console.TreatControlCAsInput;
        Console.TreatControlCAsInput = true;
        Console.CursorVisible = false;
        screen.Reset();
        try
        {
            var lastDraw = long.MinValue;
            var dirty = true;
            while (true)
            {
                if (screen.SizeChanged) { screen.Reset(); dirty = true; }
                var frame = animate ? clock.ElapsedMilliseconds / FrameMs : clock.ElapsedMilliseconds / 1000;
                if (dirty || frame != lastDraw)
                {
                    lastDraw = frame;
                    dirty = false;
                    MenuView.Render(screen, model, DateTime.Now, info, summary, clock.Elapsed.TotalSeconds);
                    screen.Flush();
                }
                if (!Console.KeyAvailable)
                {
                    Thread.Sleep(20);
                    continue;
                }
                var action = model.Handle(Console.ReadKey(intercept: true));
                dirty = true;
                switch (action)
                {
                    case MenuAction.Quit:
                        return 0;
                    case MenuAction.Run run:
                        RunOnPlainScreen(run.Item, runCommand);
                        try { info = loadInfo(); } catch (Paperwasp.Config.ConfigError) { }
                        summary = loadSummary?.Invoke();
                        Console.CursorVisible = false;
                        screen.Reset();
                        break;
                }
            }
        }
        finally
        {
            Console.TreatControlCAsInput = savedCtrlC;
            Console.ResetColor();
            Console.Clear();
            Console.CursorVisible = true;
        }
    }

    private static void RunOnPlainScreen(MenuItem item, Func<string[], int> runCommand)
    {
        Console.ResetColor();
        Console.Clear();
        Console.CursorVisible = true;
        Console.TreatControlCAsInput = false;
        ColorConsole.Header("paperwasp " + string.Join(' ', item.Command!));
        int code;
        try { code = runCommand(item.Command!); }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            ColorConsole.Fail(e.Message);
            code = 1;
        }
        Console.WriteLine();
        if (code == 0 && item.Command is ["settings"])
        {
            Console.TreatControlCAsInput = true;
            Console.CursorVisible = false;
            return;
        }
        ColorConsole.Footer(code == 0, code == 0 ? "done" : $"finished with exit code {code}");
        Console.ReadKey(intercept: true);
        Console.TreatControlCAsInput = true;
        Console.CursorVisible = false;
    }
}

/// <summary>Coloured headers and ✓/✗ markers for typed commands; plain text when piped or NO_COLOR is set.</summary>
public static class ColorConsole
{
    public static bool Enabled { get; set; } = !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") is null;

    private static void With(ConsoleColor c, Action write)
    {
        if (!Enabled) { write(); return; }
        var old = Console.ForegroundColor;
        Console.ForegroundColor = c;
        try { write(); } finally { Console.ForegroundColor = old; }
    }

    public static void Header(string title)
    {
        if (!Enabled) { Console.WriteLine($"== {title} =="); return; }
        var w = Math.Clamp(Math.Max(title.Length + 16, 50), 50, Math.Max(50, Console.WindowWidth - 1));
        var bar = new string('─', w);
        if (LiveModel.Psychedelic && Vt.Enable() is not null)
        {
            var hue0 = DateTime.Now.TimeOfDay.TotalSeconds / 40;
            Console.Out.Write(
                Rainbow("┌" + bar + "┐", hue0, 0.85, 1) + "\n" +
                Rainbow("│", hue0, 0.85, 1) + "  " + Rainbow("≡ Paperwasp", hue0 + 0.15, 0.7, 1) + "  ›  " +
                Rainbow(title, hue0 + 0.35, 0.35, 1) + "\n" +
                Rainbow("└" + bar + "┘", hue0 + 0.5, 0.85, 1) + "\n");
            Console.Out.Flush();
            return;
        }
        With(ConsoleColor.Cyan, () => Console.WriteLine("┌" + bar + "┐"));
        With(ConsoleColor.White, () => Console.WriteLine("│  ≡ Paperwasp  ›  " + title));
        With(ConsoleColor.Cyan, () => Console.WriteLine("└" + bar + "┘"));
    }

    public static void Footer(bool ok, string status)
    {
        if (!Enabled)
        {
            Console.WriteLine((ok ? "  ok   " : "  FAIL ") + status);
            Console.Write("Press any key to return to the menu.");
            return;
        }
        var w = Math.Clamp(Console.WindowWidth - 1, 50, 120);
        var line = new string('─', w);
        if (LiveModel.Psychedelic && Vt.Enable() is not null)
        {
            var hue0 = DateTime.Now.TimeOfDay.TotalSeconds / 40;
            Console.Out.Write(Rainbow(line, hue0, 0.7, 0.8) + "\n");
            Console.Out.Write(ok ? "\x1b[38;2;110;255;140m  √ " + status : "\x1b[38;2;255;80;80m  × " + status);
            Console.Out.Write("\x1b[38;2;130;110;170m   │   \x1b[38;2;232;222;255mPress any key to return to the menu\x1b[0m");
            Console.Out.Flush();
            return;
        }
        With(ConsoleColor.DarkCyan, () => Console.WriteLine(line));
        With(ok ? ConsoleColor.Green : ConsoleColor.Red, () => Console.Write((ok ? "  √ " : "  × ") + status));
        Console.Write("   │   Press any key to return to the menu");
        Console.Out.Flush();
    }

    /// <summary>Inline rainbow progress bar for offline batch jobs (falls back to plain lines when piped).</summary>
    public static void Progress(TextWriter o, string label, long done, long total, TimeSpan elapsed)
    {
        var frac = total > 0 ? Math.Clamp(done / (double)total, 0, 1) : 0;
        var rate = elapsed.TotalSeconds > 0.2 ? done / elapsed.TotalSeconds : 0;
        var eta = rate > 0 && total > done ? $" · ~{LiveModel.Dur(TimeSpan.FromSeconds((total - done) / rate))} left" : "";
        if (!Enabled || Console.IsOutputRedirected)
        {
            o.WriteLine(total > 0 ? $"  {label}: {done:N0}/{total:N0} ({frac * 100:0}%)" : $"  {label}: {done:N0}");
            return;
        }
        o.Flush();
        var bar = total > 0 ? Bar(frac, 24) : $"{done:N0}";
        var line = total > 0
            ? $"  {label}  {bar}  {done:N0}/{total:N0}{eta}"
            : $"  {label}  {done:N0} ({LiveModel.Dur(elapsed)})";
        if (LiveModel.Psychedelic && Vt.Enable() is not null)
        {
            var hue = DateTime.Now.TimeOfDay.TotalSeconds * 0.15;
            Console.Out.Write("\r" + Rainbow(line, hue, 0.5, 1) + "\x1b[K");
        }
        else
        {
            Console.Out.Write("\r" + line.PadRight(Math.Min(100, Math.Max(line.Length, Console.WindowWidth - 2))));
        }
        Console.Out.Flush();
    }

    public static void EndProgress()
    {
        if (Enabled && !Console.IsOutputRedirected) { Console.Out.WriteLine(); Console.Out.Flush(); }
    }

    /// <summary>Text with a 24-bit hue gradient across it (one turn of hue over 1.5 widths), then a colour reset.</summary>
    public static string Rainbow(string text, double hue0, double sat, double val)
    {
        var sb = new System.Text.StringBuilder();
        for (var i = 0; i < text.Length; i++)
        {
            var c = Rgb.Hsv(hue0 + i / (text.Length * 1.5), sat, val);
            sb.Append("\x1b[38;2;").Append(c.R).Append(';').Append(c.G).Append(';').Append(c.B).Append('m').Append(text[i]);
        }
        return sb.Append("\x1b[0m").ToString();
    }

    public static void Ok(string text) => With(ConsoleColor.Green, () => Console.WriteLine((Enabled ? "  √ " : "  ok   ") + text));
    public static void Warn(string text) => With(ConsoleColor.Yellow, () => Console.WriteLine((Enabled ? "  ! " : "  WARN ") + text));
    public static void Fail(string text) => With(ConsoleColor.Red, () => Console.WriteLine((Enabled ? "  × " : "  FAIL ") + text));

    /// <summary>A block progress bar, e.g. "█████░░░░░  50%".</summary>
    public static string Bar(double fraction, int width = 30)
    {
        fraction = Math.Clamp(fraction, 0, 1);
        var full = (int)Math.Round(fraction * width);
        return new string('█', full) + new string('░', width - full) + $" {fraction * 100,3:0}%";
    }
}

/// <summary>Turns status lines ("  ok   …", "  WARN …", "  FAIL …") into coloured ✓ / ! / ✗ lines.</summary>
public sealed class StatusWriter(TextWriter plain) : TextWriter
{
    private readonly System.Text.StringBuilder _line = new();
    public override System.Text.Encoding Encoding => plain.Encoding;

    public override void Write(char value)
    {
        if (value == '\n') { Emit(_line.ToString().TrimEnd('\r')); _line.Clear(); }
        else _line.Append(value);
    }

    public override void Write(string? value)
    {
        foreach (var c in value ?? "") Write(c);
    }

    public override void Flush()
    {
        if (_line.Length > 0) { plain.Write(_line.ToString()); _line.Clear(); }
        plain.Flush();
    }

    private void Emit(string line)
    {
        if (!ColorConsole.Enabled) { plain.WriteLine(line); return; }
        if (line.StartsWith("  ok   ", StringComparison.Ordinal)) ColorConsole.Ok(line[7..]);
        else if (line.StartsWith("  WARN ", StringComparison.Ordinal)) ColorConsole.Warn(line[7..]);
        else if (line.StartsWith("  FAIL ", StringComparison.Ordinal)) ColorConsole.Fail(line[7..]);
        else plain.WriteLine(line);
    }
}
