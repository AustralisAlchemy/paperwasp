namespace Paperwasp.Cli.Menu;

/// <summary>
/// Animated flying bees/wasps for the Paperwasp terminal windows (desktop swarm + 1-line border rails).
/// Pure and deterministic in time <c>t</c>, using only WGL4 console-safe characters so classic Windows conhost
/// renders every frame without missing glyphs.
/// </summary>
public static class BeeSwarm
{
    private static readonly Rgb Obsidian = new(16, 10, 24);
    private static readonly Rgb GoldDeep = new(255, 204, 24);
    private static readonly Rgb GoldMid = new(255, 224, 46);
    private static readonly Rgb GoldBright = new(255, 240, 96);
    private static readonly Rgb Stinger = new(215, 205, 235);
    private static readonly Rgb PollenNear = new(255, 225, 95);
    private static readonly Rgb PollenMid = new(210, 170, 68);
    private static readonly Rgb PollenFar = new(150, 118, 78);

    /// <summary>
    /// Draws a single flying bee/wasp across the desktop band <c>[top, bottom]</c> (inclusive).
    /// Call after painting the desktop background and before drawing foreground windows so it glides behind windows
    /// and emerges naturally into the open sky and margins.
    /// </summary>
    public static void DrawDesktop(BufferScreen s, int top, int bottom, double t, bool psy, int contentWidth = 58)
    {
        _ = contentWidth;
        int w = s.Width;
        if (w < 24 || bottom - top < 4) return;

        int minY = top + 1;   // leaves room for wings at y - 1
        int maxY = bottom - 1;

        // Single Hero Paperwasp (2 rows, 5 cols): glides in a smooth, wide Lissajous flight across the screen
        DrawHero(s, t, psy, time =>
        {
            var nx = 0.5 + 0.46 * Math.Cos(time * 0.42 + 2.75) + 0.03 * Math.Sin(time * 0.95);
            var ny = 0.5 + 0.47 * Math.Sin(time * 0.58 + 4.65) + 0.02 * Math.Cos(time * 1.15);
            return (Lerp(3, w - 8, nx), Lerp(minY, maxY, ny));
        }, wingOffset: 0.0, hueOffset: 0.0);
    }

    private static void DrawHero(BufferScreen s, double t, bool psy, Func<double, (double X, double Y)> path, double wingOffset, double hueOffset)
    {
        var (fx, fy) = path(t);
        var (px, _) = path(t - 0.06);
        var right = fx >= px;
        var x = (int)Math.Round(fx);
        var y = (int)Math.Round(fy);

        // Dotted pollen flight trail behind the tail
        DrawTrail(s, t, psy, path, right, bodyWidth: 5, steps: 3, x, y);

        // Striped yellow-and-black body using half-blocks (▌/▐) for crisp vertical stripes
        if (right)
        {
            s.PutChar(x, y, '-', ConsoleColor.Gray, psy ? Stinger : null);
            s.Put(x + 1, y, "▌", ConsoleColor.Yellow, ConsoleColor.Black, psy ? GoldDeep : null, psy ? Obsidian : null);
            s.Put(x + 2, y, "▌", ConsoleColor.Yellow, ConsoleColor.Black, psy ? GoldMid : null, psy ? Obsidian : null);
            s.Put(x + 3, y, "▌", ConsoleColor.Yellow, ConsoleColor.Black, psy ? GoldBright : null, psy ? Obsidian : null);
            s.PutChar(x + 4, y, '►', ConsoleColor.Yellow, psy ? GoldBright : null);
        }
        else
        {
            s.PutChar(x, y, '◄', ConsoleColor.Yellow, psy ? GoldBright : null);
            s.Put(x + 1, y, "▐", ConsoleColor.Yellow, ConsoleColor.Black, psy ? GoldBright : null, psy ? Obsidian : null);
            s.Put(x + 2, y, "▐", ConsoleColor.Yellow, ConsoleColor.Black, psy ? GoldMid : null, psy ? Obsidian : null);
            s.Put(x + 3, y, "▐", ConsoleColor.Yellow, ConsoleColor.Black, psy ? GoldDeep : null, psy ? Obsidian : null);
            s.PutChar(x + 4, y, '-', ConsoleColor.Gray, psy ? Stinger : null);
        }

        // Flapping iridescent wings above the thorax (transparent background over plasma)
        var beatUp = ((t * 5.2 + wingOffset) % 1.0) < 0.5;
        var wingCalm = beatUp ? ConsoleColor.White : ConsoleColor.Cyan;
        Rgb? wingLeft = psy ? Rgb.Hsv(t * 0.45 + hueOffset + (beatUp ? 0.52 : 0.84), 0.42, 1.0) : null;
        Rgb? wingRight = psy ? Rgb.Hsv(t * 0.45 + hueOffset + (beatUp ? 0.62 : 0.94), 0.42, 1.0) : null;
        s.PutChar(x + 1, y - 1, beatUp ? '\\' : '/', wingCalm, wingLeft);
        s.PutChar(x + 3, y - 1, beatUp ? '/' : '\\', wingCalm, wingRight);
    }

    private static void DrawTrail(BufferScreen s, double t, bool psy, Func<double, (double X, double Y)> path,
        bool right, int bodyWidth, int steps, int bx, int by)
    {
        var tailShift = right ? 0 : bodyWidth - 1;
        for (var i = steps; i >= 1; i--)
        {
            var (tx, ty) = path(t - i * 0.17);
            var cx = (int)Math.Round(tx) + tailShift;
            var cy = (int)Math.Round(ty);
            // Don't draw on top of the bee's own body or wing cells
            if (cy == by && cx >= bx && cx < bx + bodyWidth) continue;
            if (cy == by - 1 && cx >= bx && cx < bx + bodyWidth) continue;
            var glyph = i == 1 ? '∙' : '·';
            var calm = i == 1 ? ConsoleColor.Yellow : i == 2 ? ConsoleColor.DarkYellow : ConsoleColor.DarkGray;
            Rgb? rgb = psy ? (i == 1 ? PollenNear : i == 2 ? PollenMid : PollenFar) : null;
            s.PutChar(cx, cy, glyph, calm, rgb);
        }
    }

    /// <summary>
    /// A single-line horizontal rail of <paramref name="width"/> characters with a buzzing bee cruising along it
    /// (used in the live run panel's top and bottom borders). Always emits exactly <paramref name="width"/> characters.
    /// </summary>
    public static IEnumerable<Seg> RenderBorderRail(int width, int tick, bool active, bool paused, double phase,
        double hueStep, bool reverse, bool psy)
    {
        if (width <= 0) yield break;

        IEnumerable<Seg> Dash(int count, double startHue)
        {
            if (count <= 0) yield break;
            if (!psy) { yield return new(new string('─', count), ConsoleColor.DarkCyan); yield break; }
            for (var i = 0; i < count; i += 3)
            {
                var len = Math.Min(3, count - i);
                yield return new(new string('─', len), ConsoleColor.DarkCyan, Rgb.Hsv(startHue + i * hueStep, 0.9));
            }
        }

        // Need room for a 5-cell flying bee with a little runway on either side
        if (!active || width < 10)
        {
            foreach (var seg in Dash(width, phase)) yield return seg;
            yield break;
        }

        const int beeLen = 5; // "·∙-▓►" or "◄▓-∙·"
        var maxPos = width - beeLen;
        int pos;
        bool goingRight;
        if (paused)
        {
            pos = maxPos / 2;
            goingRight = !reverse;
        }
        else
        {
            var period = Math.Max(2, maxPos * 2);
            var raw = ((reverse ? tick + maxPos : tick) % period + period) % period;
            goingRight = raw < maxPos;
            pos = goingRight ? raw : period - raw;
        }
        pos = Math.Clamp(pos, 0, maxPos);

        foreach (var seg in Dash(pos, phase)) yield return seg;

        var beat = tick % 2 == 0;
        var wingChar = paused ? "-" : beat ? "~" : "≈";
        var bodyChar = paused ? "▓" : beat ? "▓" : "≡";
        Rgb? WingRgb() => psy ? Rgb.Hsv(phase * 1.4 + (beat ? 0.52 : 0.85), 0.45, 1.0) : null;
        Rgb? BodyRgb() => psy ? (beat ? GoldMid : GoldDeep) : null;
        Rgb? HeadRgb() => psy ? GoldBright : null;
        Rgb? Trail1() => psy ? PollenNear : null;
        Rgb? Trail2() => psy ? PollenMid : null;

        if (goingRight)
        {
            yield return new(paused ? "─" : "·", paused ? ConsoleColor.DarkCyan : ConsoleColor.DarkYellow, paused ? (psy ? Rgb.Hsv(phase + pos * hueStep, 0.9) : null) : Trail2());
            yield return new(paused ? "─" : "∙", paused ? ConsoleColor.DarkCyan : ConsoleColor.Yellow, paused ? (psy ? Rgb.Hsv(phase + (pos + 1) * hueStep, 0.9) : null) : Trail1());
            yield return new(wingChar, ConsoleColor.Cyan, WingRgb());
            yield return new(bodyChar, ConsoleColor.Yellow, BodyRgb());
            yield return new("►", ConsoleColor.White, HeadRgb());
        }
        else
        {
            yield return new("◄", ConsoleColor.White, HeadRgb());
            yield return new(bodyChar, ConsoleColor.Yellow, BodyRgb());
            yield return new(wingChar, ConsoleColor.Cyan, WingRgb());
            yield return new(paused ? "─" : "∙", paused ? ConsoleColor.DarkCyan : ConsoleColor.Yellow, paused ? (psy ? Rgb.Hsv(phase + (pos + 3) * hueStep, 0.9) : null) : Trail1());
            yield return new(paused ? "─" : "·", paused ? ConsoleColor.DarkCyan : ConsoleColor.DarkYellow, paused ? (psy ? Rgb.Hsv(phase + (pos + 4) * hueStep, 0.9) : null) : Trail2());
        }

        var tail = width - pos - beeLen;
        foreach (var seg in Dash(tail, phase + (pos + beeLen) * hueStep)) yield return seg;
    }

    private static double Lerp(double a, double b, double u) => a + (b - a) * Math.Clamp(u, 0, 1);
}
