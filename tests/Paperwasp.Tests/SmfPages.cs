using System.Globalization;
using System.Text;

namespace Paperwasp.Tests;

/// <summary>
/// Synthetic SMF 2.1.7 pages for parser tests, written from the default theme templates (BoardIndex,
/// MessageIndex, Display, Memberlist, Profile, constructPageIndex) and checked against the first build's
/// stored pages. Pages are wrapped in FakeForum.Page (served to member 7482).
/// </summary>
public static class SmfPages
{
    public const string B = TestKit.Base;
    public static readonly string Root = B[..B.LastIndexOf('/')];

    public static string Frame(string content, long member = FakeForum.MemberId) =>
        FakeForum.Page(member, "abcdefghi", "0123456789abcdef0123456789abcdef", content);

    private static string F(bool framed, string content) => framed ? Frame(content) : content;

    public static string Comma(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>Port of Sources/Subs.php constructPageIndex (compact mode). urlFmt has {0} for the offset.</summary>
    public static string PageIndex(string urlFmt, long start, long maxValue, int perPage, int contiguous = 5, string? allUrl = null)
    {
        start = Math.Min(Math.Max(0, start), maxValue);
        start -= start % perPage;
        var last = maxValue > 0 ? (maxValue - 1) / perPage * perPage : 0;
        string Link(long s, string label) => $"<a class=\"nav_page\" href=\"{string.Format(CultureInfo.InvariantCulture, urlFmt, s)}\">{label}</a> ";
        var o = new StringBuilder("<span class=\"pages\">Pages</span>");
        if (start != 0) o.Append(Link(start - perPage, "<span class=\"main_icons previous_page\"></span>"));
        var pc = contiguous / 2;
        if (maxValue > 0)
        {
            if (start > perPage * pc) o.Append(Link(0, "1"));
            if (start > perPage * (pc + 1)) o.Append("<span class=\"expand_pages\" onclick=\"expandPages(this, ...);\"> ... </span>");
            for (var n = -pc; n <= pc; n++)
            {
                var s = start + perPage * n;
                if (n == 0) o.Append($"<span class=\"current_page\">{start / perPage + 1}</span> ");
                else if ((n < 0 && start >= perPage * -n) || (n > 0 && s <= last)) o.Append(Link(s, (s / perPage + 1).ToString(CultureInfo.InvariantCulture)));
            }
            if (start + perPage * (pc + 1) < last) o.Append("<span class=\"expand_pages\" onclick=\"expandPages(this, ...);\"> ... </span>");
            if (start + perPage * pc < last) o.Append(Link(last, (last / perPage + 1).ToString(CultureInfo.InvariantCulture)));
            if (start != last) o.Append(Link(start + perPage, "<span class=\"main_icons next_page\"></span>"));
        }
        if (allUrl is not null && last > 0) o.Append($"<a class=\"nav_page\" href=\"{allUrl}\">All</a>");
        return o.ToString();
    }

    // ---- board index ----------------------------------------------------------------------------------

    public sealed record Child(long Id, string Name, long Topics, long Posts, bool Redirect = false, bool New = false);

    public sealed record Brd(long Id, string Name, long Posts = 0, long Topics = 0, string Desc = "", bool Redirect = false, long Clicks = 0)
    {
        public List<Child> Children { get; init; } = [];
        public List<(long Id, string Name)> Mods { get; init; } = [];
        public string LastTime { get; init; } = "<strong>Today</strong> at 10:00:00";
    }

    public static string BoardBlock(Brd b)
    {
        var icon = b.Redirect
            ? $"<a href=\"{B}/board,{b.Id}.0.html\" class=\"board_redirect\" title=\"Redirect Board\"></a>"
            : $"<a href=\"{B}?action=unread;board={b.Id}.0;children\" class=\"board_off\" title=\"No New Posts\"></a>";
        var mods = b.Mods.Count == 0 ? "" :
            $"<p class=\"moderators\">{(b.Mods.Count == 1 ? "Moderator" : "Moderators")}: " +
            string.Join(", ", b.Mods.Select(m => $"<a href=\"{B}?action=profile;u={m.Id}\" title=\"Board Moderator\">{m.Name}</a>")) + "</p>";
        var stats = b.Redirect ? $"<p>\n\t\t\tRedirects: {Comma(b.Clicks)}\n\t\t</p>" : $"<p>\n\t\t\tPosts: {Comma(b.Posts)}<br>Topics: {Comma(b.Topics)}\n\t\t</p>";
        var last = b.Redirect ? "" :
            $"<p><strong>Last post: </strong>{b.LastTime} <span class=\"postby\"><a href=\"{B}/topic,9.msg99.html#new\" title=\"Re: x\">Re: x</a> by " +
            $"<a href=\"{B}?action=profile;u=5\">Someone</a></span></p>";
        var kids = "";
        if (b.Children.Count > 0)
        {
            var links = b.Children.Select(c => c.Redirect
                ? $"<span><a href=\"{B}/board,{c.Id}.0.html\" title=\"{Comma(c.Posts)} Redirects - Elsewhere\">{c.Name}</a></span>"
                : (c.New ? $"<span class=\"strong\"><a href=\"{B}?action=unread;board={c.Id}\" title=\"New Posts (Topics: {Comma(c.Topics)}, Posts: {Comma(c.Posts)})\" class=\"new_posts\">New</a> " : "<span>") +
                  $"<a href=\"{B}/board,{c.Id}.0.html\" title=\"No New Posts (Topics: {Comma(c.Topics)}, Posts: {Comma(c.Posts)})\">{c.Name}</a></span>");
            kids = $"<div id=\"board_{b.Id}_children\" class=\"children\"><p><strong id=\"child_list_{b.Id}\">Sub-Boards</strong>{string.Join(" ", links)}</p></div>";
        }
        return $"""

				<div id="board_{b.Id}" class="up_contain ">
					<div class="board_icon">
						{icon}
					</div>
					<div class="info">
		<a class="subject mobile_subject" href="{B}/board,{b.Id}.0.html" id="b{b.Id}">
			{b.Name}
		</a>
		<div class="board_description">{b.Desc}</div>{mods}
					</div><!-- .info -->
					<div class="board_stats">
						{stats}
					</div>
					<div class="lastpost">
						{last}
					</div>{kids}
				</div><!-- #board_[id] -->
""";
    }

    public static string BoardIndexContent(IEnumerable<(long Id, string Name, List<Brd> Boards)> categories)
    {
        var o = new StringBuilder("<div id=\"boardindex_table\" class=\"boardindex_table\">");
        foreach (var (cid, name, boards) in categories)
            o.Append($"""

		<div class="main_container">
			<div class="cat_bar " id="category_{cid}">
				<h3 class="catbg">
					<span id="category_{cid}_upshrink" class="toggle_up floatright" data-collapsed="0" title="Hide" style="display: none;"></span>
					<a id="c{cid}"></a><a href="{B}?action=unread;c={cid}" title="View new posts in {name}">{name}</a>
				</h3>
			</div>
			<div id="category_{cid}_boards" >{string.Concat(boards.Select(BoardBlock))}
			</div><!-- #category_[id]_boards -->
		</div><!-- .main_container -->
""");
        return o.Append("</div><!-- #boardindex_table -->").ToString();
    }

    public static string BoardIndex(IEnumerable<(long Id, string Name, List<Brd> Boards)> categories) => Frame(BoardIndexContent(categories));

    /// <summary>A small forum: 2 categories, board 3 with child 25, a redirect board 47.</summary>
    public static string SampleIndex() => BoardIndex([
        (1, "General", [
            new Brd(1, "News", Posts: 1234, Topics: 56, Desc: "The <b>news</b>") { Mods = [(5, "Someone")] },
            new Brd(3, "Chemistry", Posts: 2257, Topics: 269) { Children = [new Child(25, "Child", 10, 40)] },
        ]),
        (2, "Archives", [new Brd(47, "Elsewhere", Redirect: true, Clicks: 129001)]),
    ]);

    // ---- board pages ----------------------------------------------------------------------------------

    public sealed record Tpc(long Id, long First, long Last, string Subject)
    {
        public long Replies { get; init; }
        public long Views { get; init; }
        public object Starter { get; init; } = (5L, "Someone"); // (id, name) or a guest name
        public object LastBy { get; init; } = (6L, "Other");
        public bool Sticky { get; init; }
        public bool Locked { get; init; }
        public bool Moved { get; init; }
        public bool Poll { get; init; }
        public long? NewFrom { get; init; }
        public bool Approved { get; init; } = true;
    }

    private static string Who(object w) => w is ValueTuple<long, string> t
        ? $"<a href=\"{B}?action=profile;u={t.Item1}\" title=\"View the profile of {t.Item2}\">{t.Item2}</a>"
        : (string)w;

    public static string TopicRow(Tpc t)
    {
        var cls = "windowbg" + (t.Sticky ? " sticky" : "") + (t.Locked ? " locked" : "");
        var icons = string.Concat(new[] { ("lock", t.Locked), ("sticky", t.Sticky), ("move", t.Moved), ("poll", t.Poll) }
            .Where(x => x.Item2).Select(x => $"<span class=\"main_icons {x.Item1}\"></span>"));
        var nw = t.NewFrom is { } nf ? $"<a href=\"{B}/topic,{t.Id}.msg{nf}.html#new\" id=\"newicon{t.First}\" class=\"new_posts\">New</a>" : "";
        var lastHref = t.Replies == 0 ? $"{B}/topic,{t.Id}.0.html#new" : $"{B}/topic,{t.Id}.msg{t.Last}.html#new";
        return $"""

				<div class="{cls}">
					<div class="board_icon"><img src="x.png" alt=""></div>
					<div class="info info_block">
						<div >
							<div class="icons floatright">{icons}</div>
							<div class="message_index_title">
								{nw}
								<span class="preview{(t.Sticky ? " bold_text" : "")}" title="preview">
									<span id="msg_{t.First}"><a href="{B}/topic,{t.Id}.0.html">{t.Subject}</a>{(t.Approved ? "" : "&nbsp;<em>(awaiting approval)</em>")}</span>
								</span>
							</div>
							<p class="floatleft">
								Started by {Who(t.Starter)}
							</p>
							<span id="pages{t.First}" class="topic_pages"><span class="pages">Pages</span><a class="nav_page" href="{B}/topic,{t.Id}.0.html">1</a></span>
						</div>
					</div><!-- .info -->
					<div class="board_stats centertext">
						<p>Replies: {Comma(t.Replies)}<br>Views: {Comma(t.Views)}</p>
					</div>
					<div class="lastpost">
						<p><a href="{lastHref}">28 November 2026, 22:34:44</a><br>by {Who(t.LastBy)}</p>
					</div>
				</div><!-- $topic[css_class] -->
""";
    }

    public static string BoardPage(long boardId, string name, IEnumerable<Tpc> topics, long start = 0, long? total = null, int perPage = 50,
        IEnumerable<Brd>? children = null, string desc = "A board about things.", bool framed = true)
    {
        var list = topics.ToList();
        var pi = PageIndex($"{B}/board,{boardId}.{{0}}.html", start, total ?? list.Count, perPage);
        var kids = children is null ? "" :
            $"<div id=\"board_{boardId}_childboards\" class=\"boardindex_table main_container\"><div class=\"cat_bar\"><h3 class=\"catbg\">Sub-Boards</h3></div>" +
            string.Concat(children.Select(BoardBlock)) + "</div>";
        return F(framed, $"""
<div id="display_head" class="information">
			<h2 class="display_title">{name}</h2>
			<p>{desc}</p>
			<p>Moderator: <a href="{B}?action=profile;u=5">Someone</a>.</p>
		</div>{kids}
	<div class="pagesection">
		<div class="pagelinks floatleft">
			<a href="#bot" class="button">Go Down</a>
			{pi}
		</div>
	</div>
		<div id="messageindex">
			<div class="title_bar" id="topic_header"><div class="info">Subject / Started by</div></div>
			<div id="topic_container">{string.Concat(list.Select(TopicRow))}
			</div><!-- #topic_container -->
		</div><!-- #messageindex -->
	<div class="pagesection"><div class="pagelinks floatleft">{pi}</div></div>
""");
    }

    // ---- topic pages ----------------------------------------------------------------------------------

    public const string DefaultPoster = $"""
<h4><a href="{B}?action=pm;sa=send;u=5" title="Offline"><span class="off"></span></a>
	<a href="{B}?action=profile;u=5" title="View the profile of Someone">Someone</a></h4>
	<ul class="user_info"><li class="membergroup">Member</li><li class="postcount">Posts: 1,234</li></ul>
""";

    /// <summary>Per-post overrides: the poster block, the time text, the edit marker's inner HTML, the attachment footer's inner HTML.</summary>
    public sealed record PostExtra(string? Poster = null, string? Time = null, string? Modified = null, string? Footer = null);

    /// <summary>bodies[msg] overrides a post's body (raw HTML, as served); sigs[msg] its signature; extras[msg] the rest.</summary>
    public static string TopicPage(long topicId, string subject, IReadOnlyList<long> msgs, long start = 0, long? totalPosts = null, int perPage = 50,
        ISet<long>? unapproved = null, IDictionary<long, string>? bodies = null, IDictionary<long, string>? sigs = null, long boardId = 3,
        bool allLink = false, long? formTopic = null, long? formStart = null, bool framed = true, IDictionary<long, PostExtra>? extras = null)
    {
        var total = totalPosts ?? msgs.Count;
        var pi = PageIndex($"{B}/topic,{topicId}.{{0}}.html", start, total, perPage, allUrl: allLink ? $"{B}/topic,{topicId}.0/all.html" : null);
        var posts = new StringBuilder();
        for (var i = 0; i < msgs.Count; i++)
        {
            var m = msgs[i];
            var counter = start + i;
            var num = counter > 0 ? $"<span class=\"page_number floatright\">#{counter}</span>" : "";
            var body = bodies?.TryGetValue(m, out var bb) == true ? bb : $"Body of {m}.";
            var sig = sigs?.TryGetValue(m, out var ss) == true ? ss : "sig";
            var x = extras?.TryGetValue(m, out var xx) == true ? xx : new PostExtra();
            var footer = x.Footer is null ? "" : $"<div id=\"msg_{m}_footer\" class=\"attachments\">{x.Footer}</div><!-- #msg_[id]_footer -->";
            posts.Append($"""

				<div class="{(unapproved?.Contains(m) == true ? "approvebg" : "windowbg")}" id="msg{m}">
					<div class="post_wrapper">
						<div class="poster">{x.Poster ?? DefaultPoster}</div>
						<div class="postarea">
							<div class="keyinfo">
								<div id="subject_{m}" class="subject_title subject_hidden"><a href="{B}?msg={m}" rel="nofollow">Re: {subject}</a></div>
								{num}
								<div class="postinfo">
									<a href="{B}?msg={m}" rel="nofollow" title="Re: {subject}" class="smalltext">{x.Time ?? "28 November 2026, 22:34:44"}</a>
									<span class="smalltext modified floatright" id="modified_{m}">{x.Modified}</span>
								</div>
							</div>
							<div class="post">
								<div class="inner" data-msgid="{m}" id="msg_{m}">
									{body}
								</div>
							</div><!-- .post -->
							{footer}
						</div>
						<div class="moderatorbar"><div class="signature" id="msg_{m}_signature">{sig}</div></div>
					</div>
				</div>
				<hr class="post_separator">
""");
        }
        return F(framed, $"""
<div class="navigate_section"><ul><li><a href="{B}"><span>Forum</span></a></li>
			<li><a href="{B}/board,{boardId}.0.html"><span>Board</span></a></li>
			<li class="last"><a href="{B}/topic,{topicId}.0.html"><span>{subject}</span></a></li></ul></div>
<div id="display_head" class="information">
			<h2 class="display_title"><span id="top_subject">{subject}</span></h2>
		</div>
		<div class="pagesection top"><div class="pagelinks floatleft">{pi}</div></div>
		<div id="forumposts">
			<form action="{B}?action=quickmod2;topic={formTopic ?? topicId}.{formStart ?? start}" method="post" accept-charset="UTF-8" name="quickModForm" id="quickModForm" onsubmit="return false">{posts}
			</form>
		</div><!-- #forumposts -->
		<div class="pagesection"><div class="pagelinks floatleft">{pi}</div></div>
""");
    }

    // ---- members --------------------------------------------------------------------------------------

    public static string MemberList(IEnumerable<(long Id, string Name, string Position, string Registered, long Posts)> rows, long start = 0,
        long total = 120, int perPage = 50, string sort = "real_name", bool framed = true)
    {
        var idx = PageIndex(B + "?action=mlist;sort=" + sort + ";start={0}", start, total, perPage);
        var trs = string.Concat(rows.Select(r => $"""

<tr class="windowbg">
<td class="is_online centertext"><a href="{B}?action=pm;sa=send;u={r.Id}" title="{(r.Id == 7 ? "Online" : "Offline")}"><span class="{(r.Id == 7 ? "on" : "off")}" title="x"></span></a></td>
<td class="real_name lefttext"><a href="{B}?action=profile;u={r.Id}" title="View the profile of {r.Name}">{r.Name}</a></td>
<td class="website_url centertext">{(r.Id % 2 == 1 ? "<a href=\"https://example.org/\" target=\"_blank\"><span class=\"main_icons www\"></span></a>" : "")}</td>
<td class="id_group centertext">{r.Position}</td>
<td class="registered centertext">{r.Registered}</td>
<td class="post_count centertext">{(r.Posts > 0 ? $"<div class=\"generic_bar\"><div class=\"bar\" style=\"width: 0%;\"></div><span>{Comma(r.Posts)}</span></div>" : "")}
</td>
</tr>
"""));
        string Th(string c, string sel = "") => $"<th scope=\"col\" class=\"{c}{sel}\"><a href=\"{B}?action=mlist;sort={c};start=0\">{c}</a></th>";
        return F(framed, $"""

<div class="main_section" id="memberlist">
<div class="pagesection"><div class="pagelinks floatleft">{idx}</div></div>
<div id="mlist"><table class="table_grid">
<thead><tr class="title_bar">{Th("is_online")}{Th("real_name", sort == "real_name" ? " lefttext selected" : " lefttext")}{Th("website_url")}{Th("id_group")}{Th("registered")}{Th("post_count", sort == "post_count" ? " selected" : "")}</tr></thead>
<tbody>{trs}</tbody></table></div>
<div class="pagesection"><div class="pagelinks floatleft">{idx}</div></div>
</div>
""");
    }

    public static string Profile(long memberId, string name = "carl", string position = "Global Moderator", string posts = "5,626 (1.061 per day)",
        string? avatar = null, string? signature = "Yours, <b>carl</b>", string extra = "", string? lastActive = "12 November 2026, 20:34:45",
        long? menuId = null, bool framed = true)
    {
        var u = menuId ?? memberId;
        var av = avatar is null ? "" : $"<img class=\"avatar\" src=\"{avatar}\" alt=\"\">";
        var la = lastActive is null ? "" : $"<dt>Last active: </dt><dd>{lastActive}</dd>";
        var sig = signature is null ? "" : $"<div class=\"signature\"><h5>Signature:</h5>{signature}</div>";
        return F(framed, $"""

<div id="genericmenu"><ul class="dropmenu">
<li><a href="{B}?action=profile;area=summary;u={u}">Summary</a></li>
<li><a href="{B}?action=profile;area=showposts;sa=messages;u={u}">Messages</a></li></ul></div>
<div id="admin_content"><div id="profileview" class="roundframe flow_auto noup">
<div id="basicinfo">
<div class="username clear"><h4>{name} <span class="position">{position}</span></h4></div>
{av}
<ul class="icon_fields clear">
<li><a href="https://example.org/" title="My site" target="_blank"><span class="main_icons www" title="My site"></span></a></li>
<li class="custom_field"><span class=" main_icons gender_1" title="Male"></span></li></ul>
<span id="userstatus"><a href="{B}?action=pm;sa=send;u={memberId}" title="Offline"><span class="off" title="Offline"></span></a></span>
</div>
<div id="detailedinfo">
<dl class="settings"><dt>Posts: </dt><dd>{posts}</dd><dt>Personal text: </dt><dd>hazelnut crime</dd><dt>Age:</dt><dd>N/A</dd>{extra}</dl>
<dl class="settings"><dt>Location:</dt><dd>europe</dd></dl>
<dl class="settings noborder"><dt>Date registered: </dt><dd>23 May 2012, 07:56:42</dd>
<dt>Local Time:</dt><dd>30 November 2026, 17:13:37</dd><dt>Language:</dt><dd>English</dd>{la}</dl>
{sig}
</div></div></div>
""");
    }

    // ---- feed -----------------------------------------------------------------------------------------

    public static string Feed(IEnumerable<(long Msg, long Topic, long Board, long Poster, string Utc)> posts) =>
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
        $"<smf:xml-feed xml:lang=\"en-US\" xmlns:smf=\"http://www.simplemachines.org/xml/recent\" version=\"2.1.7\" forum-name=\"Test\" forum-url=\"{B}\" source=\"{B}?action=.xml;type=smf;sa=recent;limit=255\">\n" +
        string.Concat(posts.Select(p => $"""
	<recent-post>
		<time UTC="{p.Utc}"><![CDATA[{p.Utc}]]></time>
		<id>{p.Msg}</id>
		<subject><![CDATA[Re: x]]></subject>
		<body><![CDATA[cut short...]]></body>
		<poster><name><![CDATA[n]]></name><id>{p.Poster}</id><link>{B}?action=profile;u={p.Poster}</link></poster>
		<topic><subject><![CDATA[x]]></subject><id>{p.Topic}</id><link>{B}/topic,{p.Topic}.new.html#new</link></topic>
		<board><name><![CDATA[b]]></name><id>{p.Board}</id><link>{B}/board,{p.Board}.0.html</link></board>
		<link>{B}/topic,{p.Topic}.msg{p.Msg}.html#msg{p.Msg}</link>
	</recent-post>

""")) + "</smf:xml-feed>";
}
