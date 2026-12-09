using System.Text.RegularExpressions;

namespace Paperwasp.Config;

/// <summary>
/// Small, comment-keeping edits to config.toml: one key's line is rewritten in place (or added to its section),
/// and the result must still load and validate before anything is written.
/// </summary>
public static partial class ConfigFile
{
    /// <summary>A TOML string for a path: a literal string ('...', backslashes kept) unless it holds a quote.</summary>
    public static string TomlString(string s)
    {
        if (!s.Contains('\'') && !s.Any(char.IsControl)) return $"'{s}'";
        return "\"" + s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";
    }

    /// <summary>The config text with [section] key set to a string value; comments and everything else kept.</summary>
    public static string SetString(string toml, string section, string key, string value) =>
        SetRaw(toml, section, key, TomlString(value));

    /// <summary>The config text with [section] key set to an already-formatted TOML value (bool, number, array, string); comments kept.</summary>
    public static string SetRaw(string toml, string section, string key, string rawTomlValue)
    {
        var nl = toml.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = toml.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        var current = "";
        int sectionLine = -1, sectionEnd = lines.Count;
        for (var i = 0; i < lines.Count; i++)
        {
            var h = SectionHeader().Match(lines[i]);
            if (h.Success)
            {
                if (current == section && sectionLine >= 0) { sectionEnd = i; break; }
                current = h.Groups[1].Value.Trim();
                if (current == section) sectionLine = i;
                continue;
            }
            if (current != section) continue;
            var m = KeyLine(key).Match(lines[i]);
            if (!m.Success) continue;
            // keep a trailing comment, if any, aligned as before
            var rest = m.Groups["rest"].Value;
            var comment = TrailingComment(rest);
            var newLine = $"{m.Groups["lead"].Value}{rawTomlValue}";
            if (comment is not null) newLine = newLine.PadRight(Math.Max(newLine.Length + 1, m.Groups["lead"].Length + rest.Length - comment.Length)) + comment;
            lines[i] = newLine;
            return string.Join(nl, lines);
        }
        var line = $"{key} = {rawTomlValue}";
        if (sectionLine < 0)
        {
            while (lines.Count > 0 && lines[^1].Length == 0) lines.RemoveAt(lines.Count - 1);
            lines.AddRange(["", $"[{section}]", line, ""]);
        }
        else lines.Insert(sectionLine + 1, line);
        return string.Join(nl, lines);
    }

    /// <summary>Validates and atomically saves a single TOML key in config.toml, keeping all comments and formatting.</summary>
    public static AppConfig SaveRaw(string configPath, string section, string key, string rawTomlValue)
    {
        var text = File.ReadAllText(configPath);
        var edited = SetRaw(text, section, key, rawTomlValue);
        var cfg = AppConfig.Parse(edited); // throws ConfigError before anything is written
        var tmp = configPath + ".tmp";
        File.WriteAllText(tmp, edited, new System.Text.UTF8Encoding(false));
        File.Move(tmp, configPath, overwrite: true);
        return cfg;
    }

    /// <summary>Sets [paths] data_dir in the config file, after checking the edited file still loads.</summary>
    public static AppConfig SetDataDir(string configPath, string dataDir)
    {
        var cfg = SaveRaw(configPath, "paths", "data_dir", TomlString(dataDir));
        if (!string.Equals(cfg.Paths.DataDir, dataDir, StringComparison.Ordinal))
            throw new ConfigError("could not update paths.data_dir in the config file");
        return cfg;
    }

    /// <summary>The comment at the end of a value ("  # ..."), ignoring '#' inside quotes; null when none.</summary>
    private static string? TrailingComment(string rest)
    {
        char? q = null;
        for (var i = 0; i < rest.Length; i++)
        {
            var c = rest[i];
            if (q is null && c is '\'' or '"') q = c;
            else if (q == '"' && c == '\\') i++;
            else if (q == c) q = null;
            else if (q is null && c == '#') return rest[i..];
        }
        return null;
    }

    [GeneratedRegex(@"^\s*\[([^\[\]]+)\]\s*(#.*)?$")]
    private static partial Regex SectionHeader();

    private static Regex KeyLine(string key) => new($@"^(?<lead>\s*{Regex.Escape(key)}\s*=\s*)(?<rest>.*)$");
}
