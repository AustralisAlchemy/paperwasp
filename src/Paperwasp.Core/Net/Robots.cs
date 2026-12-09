using System.Globalization;
using System.Text.RegularExpressions;

namespace Paperwasp.Net;

/// <summary>A small robots.txt parser: groups by user-agent, longest-match Allow/Disallow with * and $, Crawl-delay.</summary>
public sealed class Robots
{
    private sealed record Rule(bool Allow, string Pattern, Regex Rx);
    private sealed class Group
    {
        public List<string> Agents { get; } = [];
        public List<Rule> Rules { get; } = [];
        public double? CrawlDelay { get; set; }
    }

    private readonly List<Group> _groups;
    public bool IsAllowAll { get; }

    private Robots(List<Group> groups, bool allowAll) { _groups = groups; IsAllowAll = allowAll; }

    public static Robots AllowAll() => new([], true);

    public static Robots Parse(string text)
    {
        var groups = new List<Group>();
        Group? current = null;
        var lastWasAgent = false;
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine;
            var hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash];
            line = line.Trim();
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var key = line[..colon].Trim().ToLowerInvariant();
            var value = line[(colon + 1)..].Trim();
            if (key == "user-agent")
            {
                if (current is null || !lastWasAgent) { current = new Group(); groups.Add(current); }
                current.Agents.Add(value.ToLowerInvariant());
                lastWasAgent = true;
                continue;
            }
            lastWasAgent = false;
            if (current is null) continue;
            switch (key)
            {
                case "allow" or "disallow":
                    // "Disallow:" with nothing means allow all: no rule.
                    if (value.Length > 0) current.Rules.Add(new Rule(key == "allow", value, ToRegex(value)));
                    break;
                case "crawl-delay":
                    if (double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && d >= 0) current.CrawlDelay = d;
                    break;
            }
        }
        return new Robots(groups, false);
    }

    private static Regex ToRegex(string pattern)
    {
        var anchored = pattern.EndsWith('$');
        var p = anchored ? pattern[..^1] : pattern;
        var rx = "^" + string.Join(".*", p.Split('*').Select(Regex.Escape)) + (anchored ? "$" : "");
        return new Regex(rx, RegexOptions.CultureInvariant);
    }

    /// <summary>The groups that apply: those naming a token in our User-Agent, else the "*" group.</summary>
    private List<Group> GroupsFor(string userAgent)
    {
        var ua = userAgent.ToLowerInvariant();
        var specific = _groups.Where(g => g.Agents.Any(a => a != "*" && ua.Contains(a, StringComparison.Ordinal))).ToList();
        return specific.Count > 0 ? specific : _groups.Where(g => g.Agents.Contains("*")).ToList();
    }

    /// <summary>path is the path plus query, e.g. "/talk/index.php?action=login".</summary>
    public bool Allows(string userAgent, string path)
    {
        if (IsAllowAll) return true;
        Rule? best = null;
        foreach (var r in GroupsFor(userAgent).SelectMany(g => g.Rules))
        {
            if (!r.Rx.IsMatch(path)) continue;
            if (best is null || r.Pattern.Length > best.Pattern.Length || (r.Pattern.Length == best.Pattern.Length && r.Allow)) best = r;
        }
        return best?.Allow ?? true;
    }

    public double? CrawlDelay(string userAgent) => IsAllowAll ? null : GroupsFor(userAgent).Select(g => g.CrawlDelay).Max();
}
