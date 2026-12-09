using System.Globalization;
using System.Text;

namespace Paperwasp.Cli.Menu;

/// <summary>
/// A character grid with colours: a console colour per cell (the calm look, and the fallback), plus an optional
/// 24-bit colour per cell that wins where the console supports it. Rendering draws here; ConsoleScreen copies
/// changes to the console.
/// </summary>
public class BufferScreen
{
    public int Width { get; private set; }
    public int Height { get; private set; }
    private char[,] _ch;
    private ConsoleColor[,] _fg, _bg;
    private Rgb?[,] _frgb, _brgb;

    public BufferScreen(int width, int height)
    {
        Width = width; Height = height;
        _ch = new char[width, height]; _fg = new ConsoleColor[width, height]; _bg = new ConsoleColor[width, height];
        _frgb = new Rgb?[width, height]; _brgb = new Rgb?[width, height];
        Fill(0, 0, width, height, ' ', ConsoleColor.Gray, ConsoleColor.Black);
    }

    protected void Resize(int width, int height)
    {
        Width = width; Height = height;
        _ch = new char[width, height]; _fg = new ConsoleColor[width, height]; _bg = new ConsoleColor[width, height];
        _frgb = new Rgb?[width, height]; _brgb = new Rgb?[width, height];
        Fill(0, 0, width, height, ' ', ConsoleColor.Gray, ConsoleColor.Black);
    }

    public char CharAt(int x, int y) => _ch[x, y];
    public ConsoleColor FgAt(int x, int y) => _fg[x, y];
    public ConsoleColor BgAt(int x, int y) => _bg[x, y];
    public Rgb? FrgbAt(int x, int y) => _frgb[x, y];
    public Rgb? BrgbAt(int x, int y) => _brgb[x, y];
    public string Row(int y) => new(Enumerable.Range(0, Width).Select(x => _ch[x, y]).ToArray());
    public string Text => string.Join("\n", Enumerable.Range(0, Height).Select(Row));

    private bool In(int x, int y) => x >= 0 && x < Width && y >= 0 && y < Height;

    public void Put(int x, int y, string text, ConsoleColor fg, ConsoleColor bg, Rgb? frgb = null, Rgb? brgb = null)
    {
        if (y < 0 || y >= Height) return;
        for (var i = 0; i < text.Length; i++)
        {
            var cx = x + i;
            if (cx < 0 || cx >= Width) continue;
            _ch[cx, y] = text[i]; _fg[cx, y] = fg; _bg[cx, y] = bg; _frgb[cx, y] = frgb; _brgb[cx, y] = brgb;
        }
    }

    public void Fill(int x, int y, int w, int h, char c, ConsoleColor fg, ConsoleColor bg, Rgb? frgb = null, Rgb? brgb = null)
    {
        for (var yy = y; yy < y + h; yy++) Put(x, yy, new string(c, Math.Max(0, w)), fg, bg, frgb, brgb);
    }

    /// <summary>Places one character while keeping the cell's existing background colour (transparent overlay).</summary>
    public void PutChar(int x, int y, char c, ConsoleColor fg, Rgb? frgb = null)
    {
        if (!In(x, y)) return;
        _ch[x, y] = c; _fg[x, y] = fg; _frgb[x, y] = frgb;
    }

    /// <summary>Sets a cell's 24-bit colours (null leaves that one as it is); the character stays.</summary>
    public void Tint(int x, int y, Rgb? fg, Rgb? bg)
    {
        if (!In(x, y)) return;
        if (fg is not null) _frgb[x, y] = fg;
        if (bg is not null) _brgb[x, y] = bg;
    }

    /// <summary>A window's drop shadow: what's underneath stays visible, darkened.</summary>
    public void Shade(int x, int y, int w, int h)
    {
        for (var yy = Math.Max(0, y); yy < Math.Min(Height, y + h); yy++)
            for (var xx = Math.Max(0, x); xx < Math.Min(Width, x + w); xx++)
            {
                _fg[xx, yy] = ConsoleColor.DarkGray; _bg[xx, yy] = ConsoleColor.Black;
                _frgb[xx, yy] = _frgb[xx, yy]?.Scale(0.3);
                _brgb[xx, yy] = _brgb[xx, yy]?.Scale(0.25);
            }
    }

    /// <summary>A double-line window with a centred title and a shadow.</summary>
    public void Window(int x, int y, int w, int h, string title, ConsoleColor fg, ConsoleColor bg, bool shadow = true,
        Rgb? frgb = null, Rgb? brgb = null)
    {
        if (shadow) { Shade(x + 2, y + h, w, 1); Shade(x + w, y + 1, 2, h); }
        Put(x, y, "╔" + new string('═', w - 2) + "╗", fg, bg, frgb, brgb);
        for (var i = 1; i < h - 1; i++) Put(x, y + i, "║" + new string(' ', w - 2) + "║", fg, bg, frgb, brgb);
        Put(x, y + h - 1, "╚" + new string('═', w - 2) + "╝", fg, bg, frgb, brgb);
        if (title.Length > 0)
        {
            var t = $"╡ {title} ╞";
            Put(x + (w - t.Length) / 2, y, t, fg, bg, frgb, brgb);
        }
    }

    /// <summary>The cells of a w×h frame starting at (x, y), clockwise from the top-left corner.</summary>
    public static IEnumerable<(int X, int Y)> Perimeter(int x, int y, int w, int h)
    {
        for (var i = 0; i < w; i++) yield return (x + i, y);
        for (var i = 1; i < h; i++) yield return (x + w - 1, y + i);
        for (var i = w - 2; i >= 0; i--) yield return (x + i, y + h - 1);
        for (var i = h - 2; i >= 1; i--) yield return (x, y + i);
    }

    internal bool SameCell(BufferScreen o, int x, int y) =>
        o._ch[x, y] == _ch[x, y] && o._fg[x, y] == _fg[x, y] && o._bg[x, y] == _bg[x, y]
        && o._frgb[x, y] == _frgb[x, y] && o._brgb[x, y] == _brgb[x, y];

    internal void CopyFrom(BufferScreen o)
    {
        Array.Copy(o._ch, _ch, _ch.Length); Array.Copy(o._fg, _fg, _fg.Length); Array.Copy(o._bg, _bg, _bg.Length);
        Array.Copy(o._frgb, _frgb, _frgb.Length); Array.Copy(o._brgb, _brgb, _brgb.Length);
    }

    /// <summary>
    /// The ANSI text that turns the console from front (null: unknown, redraw all) into this screen: a cursor move
    /// per run of changed cells, a colour code only where the colours change. The bottom-right cell is never written
    /// (it would scroll the console).
    /// </summary>
    public string AnsiDiff(BufferScreen? front)
    {
        var full = front is null || front.Width != Width || front.Height != Height;
        var sb = new StringBuilder();
        (ConsoleColor, ConsoleColor, Rgb?, Rgb?)? cur = null;
        for (var y = 0; y < Height; y++)
        {
            var x = 0;
            while (x < Width)
            {
                if (y == Height - 1 && x == Width - 1) break;
                if (!full && SameCell(front!, x, y)) { x++; continue; }
                sb.Append("\x1b[").Append(y + 1).Append(';').Append(x + 1).Append('H');
                while (x < Width && !(y == Height - 1 && x == Width - 1) && (full || !SameCell(front!, x, y)))
                {
                    var c = (_fg[x, y], _bg[x, y], _frgb[x, y], _brgb[x, y]);
                    if (cur != c) { AppendSgr(sb, c.Item1, c.Item2, c.Item3, c.Item4); cur = c; }
                    sb.Append(_ch[x, y]);
                    x++;
                }
            }
        }
        if (sb.Length > 0) sb.Append("\x1b[0m");
        return sb.ToString();
    }

    private static void AppendSgr(StringBuilder sb, ConsoleColor fg, ConsoleColor bg, Rgb? frgb, Rgb? brgb)
    {
        sb.Append("\x1b[");
        if (frgb is { } f) sb.Append("38;2;").Append(f.R).Append(';').Append(f.G).Append(';').Append(f.B);
        else sb.Append(LiveModel.Sgr(fg).ToString(CultureInfo.InvariantCulture));
        sb.Append(';');
        if (brgb is { } b) sb.Append("48;2;").Append(b.R).Append(';').Append(b.G).Append(';').Append(b.B);
        else sb.Append((LiveModel.Sgr(bg) + 10).ToString(CultureInfo.InvariantCulture));
        sb.Append('m');
    }
}

/// <summary>
/// The real console, double-buffered: only changed cells are written. With ANSI support (Windows 10+) each frame
/// is one write of escape codes (no flicker, 24-bit colour); otherwise console colour calls.
/// </summary>
public sealed class ConsoleScreen() : BufferScreen(Math.Max(1, Console.WindowWidth), Math.Max(1, Console.WindowHeight)), IDisposable
{
    private BufferScreen? _front;
    private readonly uint? _oldMode = Vt.Enable();
    private Stream? _out;

    public bool Ansi => _oldMode is not null;
    public bool SizeChanged => Console.WindowWidth != Width || Console.WindowHeight != Height;

    public void Reset()
    {
        Resize(Math.Max(1, Console.WindowWidth), Math.Max(1, Console.WindowHeight));
        _front = null;
        Console.ResetColor();
        Console.Clear();
    }

    public void Invalidate() => _front = null;

    public void Flush()
    {
        if (Ansi)
        {
            var text = AnsiDiff(_front);
            if (text.Length > 0)
            {
                _out ??= Console.OpenStandardOutput();
                var bytes = Encoding.UTF8.GetBytes(text);
                _out.Write(bytes, 0, bytes.Length);
                _out.Flush();
            }
        }
        else FlushWithConsoleColours();
        if (_front is null || _front.Width != Width || _front.Height != Height) _front = new BufferScreen(Width, Height);
        _front.CopyFrom(this);
    }

    private void FlushWithConsoleColours()
    {
        var full = _front is null || _front.Width != Width || _front.Height != Height;
        for (var y = 0; y < Height; y++)
        {
            var x = 0;
            while (x < Width)
            {
                if (y == Height - 1 && x == Width - 1) break;
                if (!full && SameCell(_front!, x, y)) { x++; continue; }
                var fg = FgAt(x, y);
                var bg = BgAt(x, y);
                var start = x;
                var sb = new StringBuilder();
                while (x < Width && !(y == Height - 1 && x == Width - 1) && FgAt(x, y) == fg && BgAt(x, y) == bg && (full || !SameCell(_front!, x, y)))
                {
                    sb.Append(CharAt(x, y));
                    x++;
                }
                Console.SetCursorPosition(start, y);
                Console.ForegroundColor = fg;
                Console.BackgroundColor = bg;
                Console.Write(sb.ToString());
            }
        }
    }

    public void Dispose()
    {
        _out?.Dispose();
        Vt.Restore(_oldMode);
    }
}
