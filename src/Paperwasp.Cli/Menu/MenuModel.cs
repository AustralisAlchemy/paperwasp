namespace Paperwasp.Cli.Menu;

/// <summary>
/// One menu entry: a command to run, or a sub-menu (Children). A disabled entry shows when it arrives
/// (e.g. "milestone 7"). Networked entries are marked; they still show their plan and wait for "yes".
/// </summary>
public sealed record MenuItem(char Key, string Label, string Description, string[]? Command, string? ComingIn = null,
    IReadOnlyList<MenuItem>? Children = null, bool Networked = false)
{
    public bool Enabled => ComingIn is null;
    public bool IsSubmenu => Children is not null;
}

public enum MenuOverlay { None, Help, About, Message }

public abstract record MenuAction
{
    public sealed record None : MenuAction;
    public sealed record Quit : MenuAction;
    public sealed record Run(MenuItem Item) : MenuAction;
}

/// <summary>One open menu level: its title, entries and highlight.</summary>
public sealed class MenuLevel(string title, IReadOnlyList<MenuItem> items)
{
    public string Title { get; } = title;
    public IReadOnlyList<MenuItem> Items { get; } = items;
    public int Selected { get; set; } = Math.Max(0, items.ToList().FindIndex(i => i.Enabled));
}

/// <summary>Menu state and key handling, with no console access (tested directly).</summary>
public sealed class MenuModel
{
    private readonly List<MenuLevel> _levels = [];

    /// <summary>The open levels, main menu first.</summary>
    public IReadOnlyList<MenuLevel> Levels => _levels;
    public MenuLevel Current => _levels[^1];
    public IReadOnlyList<MenuItem> Items => Current.Items;
    public int Selected => Current.Selected;
    public MenuOverlay Overlay { get; private set; }
    public string Message { get; private set; } = "";

    public MenuModel(IReadOnlyList<MenuItem> items) => _levels.Add(new MenuLevel("Main menu", items));

    public static MenuModel Default() => new(
    [
        new('1', "Doctor", "Check config, credentials, saved session, run lock and data folder (offline)", ["doctor"]),
        new('2', "Settings", "All settings (connections, pacing, mirror, sync, paths) and credentials", null, Children:
        [
            new('1', "All settings", "Interactive editor for every setting in config.toml (connections, pacing, mirror, sync, paths...)", ["settings"]),
            new('2', "Store credentials", "Type your forum username and password (masked); kept in Windows Credential Manager", ["credentials", "set"]),
            new('3', "Credentials status", "Say whether forum credentials are stored (never shows the password)", ["credentials", "check"]),
            new('4', "Forget saved session", "Delete the saved login cookies (the next run logs in again: 5 requests)", ["credentials", "forget-session"]),
            new('5', "Change data folder", "Point Paperwasp at another data folder, e.g. one copied from another computer", ["set-data-dir"]),
        ]),
        new('3', "Login test", "Check the saved session or log in (shows the plan, then asks; at most 5-6 requests)", ["login-test"], Networked: true),
        new('4', "Recon", "Board index and feed (shows the plan, then asks; about 2 requests)", ["recon"], Networked: true),
        new('5', "Crawl", "The scraper: listings, topics and members", null, Children:
        [
            new('1', "Listings: all boards", "Every listing page of every board (shows the plan, then asks; ~350 requests, ~30 min)",
                ["crawl", "--listings"], Networked: true),
            new('2', "Topics: every topic page", "Every page of every listed topic (shows the plan, then asks; ~17,300 requests, ~21 h; resumes)",
                ["crawl", "--topics"], Networked: true),
            new('3', "Members: list, profiles, avatars", "Member list, every poster's profile, forum avatars (shows the plan, then asks; ~3,400 requests)",
                ["crawl", "--members"], Networked: true),
            new('4', "Listings: dry run", "The listings plan and request count; sends nothing", ["crawl", "--listings", "--dry-run"]),
            new('5', "Topics: dry run", "What the topic crawl would fetch, and how long it takes; sends nothing", ["crawl", "--topics", "--dry-run"]),
            new('6', "Members: dry run", "What the members step would fetch; sends nothing", ["crawl", "--members", "--dry-run"]),
            new('7', "Listings report", "Each board against the index and the exact topic-page count, from stored pages (offline)",
                ["crawl", "--listings", "--reconcile"]),
            new('8', "Topics report", "Every board: topics, posts and topic pages stored vs the index (offline; parses every stored page)",
                ["crawl", "--topics", "--reconcile"]),
        ]),
        new('6', "Data", "Checks, exports and maintenance (all offline)", null, Children:
        [
            new('1', "Status", "Runs, work queue and raw store totals (offline)", ["status"]),
            new('2', "Verify", "Integrity checks: counts vs the index, gaps, orphans, raw SHA-256s (read-only)", ["verify"]),
            new('3', "CSV dump", "CSV files for Excel into the data folder's exports", ["dump"]),
            new('4', "Change data folder", "Point Paperwasp at another data folder, e.g. one copied from another computer (saved in config.toml)",
                ["set-data-dir"]),
            new('5', "Copy data for another computer", "Safe copy of the raw store and archive (work queue included) into a folder you choose",
                ["copy-data"]),
            new('6', "Reparse twice", "Rebuild every table from the raw store twice and compare (backs up first)", ["reparse", "--twice"]),
            new('7', "Raw store check", "Recompute the SHA-256 of every stored body", ["raw", "verify"]),
        ]),
        new('7', "Sync", "The weekly update, backups and the scheduled task", null, Children:
        [
            new('1', "Sync now", "Changed boards and topics, the feed, re-verification, missing checks; then a backup (shows the plan, then asks)",
                ["sync"], Networked: true),
            new('2', "Sync: dry run", "What the sync would fetch, from the stored pages; sends nothing", ["sync", "--dry-run"]),
            new('3', "Retry failed pages", "A sync that also tries pages that failed for good again (shows the plan, then asks)",
                ["sync", "--retry-failed"], Networked: true),
            new('4', "Backup now", "Copy both stores into the backup folder (offline)", ["backup"]),
            new('5', "List backups", "Backups kept and old ones (offline)", ["backup", "--list"]),
            new('6', "Scheduled task", "Whether the weekly task and the logon check are installed, and when they run next", ["schedule", "show"]),
        ]),
        new('8', "Mirror", "Browsable offline copy of the forum", null, Children:
        [
            new('1', "Pages only", "Rewrite the stored pages into the mirror folder; download nothing (offline)", ["mirror", "--pages-only"]),
            new('2', "Mirror: dry run", "What the mirror would download, and how long it takes; sends nothing", ["mirror", "--dry-run"]),
            new('3', "Download and build", "Theme files, smileys, avatars and attachments, then the pages (shows the plan, then asks)",
                ["mirror"], Networked: true),
            new('4', "Without attachments", "The same without the attachments (shows the plan, then asks)", ["mirror", "--no-attachments"], Networked: true),
        ]),
        new('9', "Statistics", "Everything about the crawler, the raw store and the archive (offline, read-only)", ["stats"]),
        new('R', "Reader", "Browse and search the archive in your browser (this computer only, offline; Ctrl+C returns here)", ["serve"]),
        new('A', "About", "Version, config and folders", null),
        new('Q', "Quit", "Leave Paperwasp", null),
    ]);

    public MenuAction Handle(ConsoleKeyInfo k)
    {
        if (Overlay != MenuOverlay.None)
        {
            Overlay = MenuOverlay.None; // any key closes a pop-up
            return new MenuAction.None();
        }
        if (k.Key == ConsoleKey.C && k.Modifiers.HasFlag(ConsoleModifiers.Control)) return new MenuAction.Quit();
        if (k.Key is ConsoleKey.Escape or ConsoleKey.LeftArrow or ConsoleKey.Backspace && _levels.Count > 1)
        {
            _levels.RemoveAt(_levels.Count - 1);
            return new MenuAction.None();
        }
        if (k.Key is ConsoleKey.Escape or ConsoleKey.F10) return new MenuAction.Quit();
        switch (k.Key)
        {
            case ConsoleKey.F1: Overlay = MenuOverlay.Help; return new MenuAction.None();
            case ConsoleKey.UpArrow: Move(-1); return new MenuAction.None();
            case ConsoleKey.DownArrow: Move(+1); return new MenuAction.None();
            case ConsoleKey.Home: Current.Selected = 0; return new MenuAction.None();
            case ConsoleKey.End: Current.Selected = Items.Count - 1; return new MenuAction.None();
            case ConsoleKey.Enter: return Activate(Items[Selected]);
            case ConsoleKey.RightArrow when Items[Selected].IsSubmenu: return Activate(Items[Selected]);
        }
        var c = char.ToUpperInvariant(k.KeyChar);
        var idx = Items.ToList().FindIndex(i => i.Key == c);
        if (idx < 0) return new MenuAction.None();
        Current.Selected = idx;
        return Activate(Items[idx]);
    }

    private void Move(int d)
    {
        // Disabled entries can be selected (so their note shows) but not run.
        Current.Selected = (Selected + d + Items.Count) % Items.Count;
    }

    private MenuAction Activate(MenuItem item)
    {
        if (_levels.Count == 1 && item.Key == 'Q') return new MenuAction.Quit();
        if (_levels.Count == 1 && item.Key == 'A') { Overlay = MenuOverlay.About; return new MenuAction.None(); }
        if (!item.Enabled)
        {
            Message = $"{item.Label} arrives in {item.ComingIn}.";
            Overlay = MenuOverlay.Message;
            return new MenuAction.None();
        }
        if (item.Children is { } children)
        {
            _levels.Add(new MenuLevel(item.Label, children));
            return new MenuAction.None();
        }
        return new MenuAction.Run(item);
    }
}
