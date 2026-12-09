using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Paperwasp.Parsers;

/// <param name="Text">As shown, whitespace collapsed.</param>
/// <param name="Utc">yyyy-MM-ddTHH:mm:ssZ.</param>
/// <param name="Relative">Shown as Today/Yesterday.</param>
/// <param name="Ambiguous">Relative, on a page generated within 5 minutes of midnight in the profile zone.</param>
public sealed record ParsedTime(string Text, string Utc, bool Relative, bool Ambiguous);

/// <summary>
/// Times as SMF renders them (Sources/Subs.php timeformat), back to UTC. Every time is in the crawl account's
/// profile zone and format (config forum.time_zone / time_format). With todayMod 2, a time on the current or
/// previous day reads "Today at 04:10:20" with only the time part of the format; "today" is the day of the
/// response's Date header in the profile zone. Returns null for text that isn't a time.
/// </summary>
public sealed class TimeParser
{
    public static readonly TimeSpan AmbiguousWindow = TimeSpan.FromMinutes(5);

    private static readonly string[] Months =
        ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];

    private static readonly Dictionary<char, string> Tokens = new()
    {
        ['d'] = @"(?<d>\d{1,2})", ['e'] = @"\s?(?<d>\d{1,2})", ['j'] = @"(?<doy>\d{3})",
        ['m'] = @"(?<m>\d{1,2})", ['B'] = @"(?<B>[A-Za-z]+)", ['b'] = @"(?<B>[A-Za-z]{3})", ['h'] = @"(?<B>[A-Za-z]{3})",
        ['Y'] = @"(?<Y>\d{4})", ['y'] = @"(?<y>\d{2})",
        ['H'] = @"(?<H>\d{1,2})", ['k'] = @"\s?(?<H>\d{1,2})", ['I'] = @"(?<I>\d{1,2})", ['l'] = @"\s?(?<I>\d{1,2})",
        ['M'] = @"(?<M>\d{2})", ['S'] = @"(?<S>\d{2})", ['p'] = @"(?<p>[AaPp][Mm])", ['P'] = @"(?<p>[AaPp][Mm])",
        ['A'] = @"[A-Za-z]+", ['a'] = @"[A-Za-z]{3}",
        ['F'] = @"(?<Y>\d{4})-(?<m>\d{2})-(?<d>\d{2})", ['T'] = @"(?<H>\d{2}):(?<M>\d{2}):(?<S>\d{2})",
        ['R'] = @"(?<H>\d{2}):(?<M>\d{2})", ['D'] = @"(?<m>\d{2})/(?<d>\d{2})/(?<y>\d{2})", ['%'] = "%",
    };
    private const string TimeTokens = "HkIlMSpPTR";
    private static readonly Regex RelativeRx = new(@"^(Today|Yesterday)\s+at\s+(.+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex GroupName = new(@"\?<(\w+)>", RegexOptions.Compiled);
    private static readonly ConcurrentDictionary<string, Regex> Cache = new();

    private readonly TimeZoneInfo _zone;
    private readonly Regex _full;
    private readonly Regex _timeOnly;

    public string Format { get; }

    public TimeParser(string timeZone, string format)
    {
        _zone = TimeZoneInfo.FindSystemTimeZoneById(timeZone);
        Format = format;
        _full = RegexFor(format);
        _timeOnly = RegexFor(TimePart(format));
    }

    public static TimeParser For(Config.AppConfig cfg) => new(cfg.Forum.TimeZone, cfg.Forum.TimeFormat);

    /// <summary>The whole-string regex for a strftime-style format; a named group used twice becomes a plain match.</summary>
    public static Regex RegexFor(string fmt) => Cache.GetOrAdd(fmt, f =>
    {
        var sb = new StringBuilder("^");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < f.Length; i++)
        {
            var c = f[i];
            if (c == '%' && i + 1 < f.Length)
            {
                var tok = f[++i];
                if (!Tokens.TryGetValue(tok, out var pat)) throw new ArgumentException($"unsupported time format token %{tok}");
                pat = GroupName.Replace(pat, m => seen.Add(m.Groups[1].Value) ? m.Value : "?:");
                sb.Append(pat);
            }
            else sb.Append(char.IsWhiteSpace(c) ? @"\s+" : Regex.Escape(c.ToString()));
        }
        return new Regex(sb.Append('$').ToString(), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    });

    /// <summary>The time-only format shown after "Today at": from the first time token to the last, as written.</summary>
    public static string TimePart(string fmt)
    {
        var idx = Enumerable.Range(0, Math.Max(0, fmt.Length - 1)).Where(i => fmt[i] == '%' && TimeTokens.Contains(fmt[i + 1])).ToList();
        if (idx.Count == 0) throw new ArgumentException($"time format '{fmt}' has no time part");
        return fmt[idx[0]..(idx[^1] + 2)];
    }

    /// <param name="serverDate">The response's Date header; needed only for Today/Yesterday.</param>
    public ParsedTime? Parse(string text, DateTimeOffset? serverDate)
    {
        var s = Html.Collapse(text.Replace(' ', ' '));
        try
        {
            var rel = RelativeRx.Match(s);
            if (rel.Success)
            {
                if (serverDate is not { } sd) return null;
                var m = _timeOnly.Match(rel.Groups[2].Value.Trim());
                if (!m.Success || Clock(m) is not { } clock) return null;
                var now = TimeZoneInfo.ConvertTime(sd, _zone);
                var day = now.Date.AddDays(rel.Groups[1].Value.Equals("yesterday", StringComparison.OrdinalIgnoreCase) ? -1 : 0);
                var sinceMidnight = now.TimeOfDay;
                var near = sinceMidnight <= AmbiguousWindow || TimeSpan.FromDays(1) - sinceMidnight <= AmbiguousWindow;
                return new ParsedTime(s, ToUtc(day + clock), true, near);
            }
            var f = _full.Match(s);
            if (!f.Success || Day(f) is not { } d || Clock(f) is not { } c) return null;
            return new ParsedTime(s, ToUtc(d + c), false, false);
        }
        catch (ArgumentOutOfRangeException) { return null; } // e.g. 31 February, hour 25
    }

    /// <summary>Splits "&lt;prefix&gt; &lt;time&gt;" at the longest trailing time.</summary>
    public (string Prefix, ParsedTime Time)? FindTrailing(string text, DateTimeOffset? serverDate)
    {
        var words = Html.Collapse(text.Replace(' ', ' ')).Split(' ');
        for (var i = 0; i < words.Length; i++)
            if (Parse(string.Join(' ', words[i..]), serverDate) is { } t)
                return (string.Join(' ', words[..i]), t);
        return null;
    }

    private string ToUtc(DateTime local)
    {
        local = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        if (_zone.IsInvalidTime(local)) local = local.AddHours(1); // inside a DST gap
        return TimeZoneInfo.ConvertTimeToUtc(local, _zone).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    }

    private static string? G(Match m, string name) => m.Groups[name] is { Success: true } g ? g.Value : null;

    private static TimeSpan? Clock(Match m)
    {
        int h;
        if (G(m, "H") is { } hh) h = Html.Int(hh);
        else if (G(m, "I") is { } ii) h = Html.Int(ii) % 12 + (string.Equals(G(m, "p"), "pm", StringComparison.OrdinalIgnoreCase) ? 12 : 0);
        else h = 0;
        var min = G(m, "M") is { } mm ? Html.Int(mm) : 0;
        var sec = G(m, "S") is { } ss ? Html.Int(ss) : 0;
        if (h > 23 || min > 59 || sec > 59) return null;
        return new TimeSpan(h, min, sec);
    }

    private static DateTime? Day(Match m)
    {
        int? year = G(m, "Y") is { } y ? Html.Int(y) : G(m, "y") is { } yy ? 2000 + Html.Int(yy) : null;
        if (year is not { } yr) return null;
        if (G(m, "doy") is { } doy) return new DateTime(yr, 1, 1).AddDays(Html.Int(doy) - 1);
        int? month = G(m, "m") is { } mo ? Html.Int(mo) : MonthOf(G(m, "B"));
        if (month is not { } mon || G(m, "d") is not { } d) return null;
        return new DateTime(yr, mon, Html.Int(d));
    }

    private static int? MonthOf(string? name)
    {
        if (name is null) return null;
        var n = name.ToLowerInvariant();
        for (var i = 0; i < Months.Length; i++)
            if (n == Months[i] || n == Months[i][..3]) return i + 1;
        return null;
    }
}
