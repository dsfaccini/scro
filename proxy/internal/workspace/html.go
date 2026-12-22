package workspace

import (
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The HTML reader below follows the tokenizer of the HTML standard (§13.2.5)
// for tags, attributes, comments and raw text. Where a mail client could show
// text this reader cannot place, it shows the text: the person may read more
// than a recipient sees, never less.

var (
	breaks = []string{"address", "article", "aside", "blockquote", "br", "center", "dd", "div", "dl", "dt", "fieldset", "figure", "footer",
		"form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre", "section", "table", "tr", "ul"}
	spaces = []string{"td", "th", "img", "input", "button", "option"}
	// shownAttributes hold text a client shows, with images off for alt.
	shownAttributes = []string{"alt", "placeholder"}
	// linkAttributes hold one address a client opens or loads, listAttributes
	// several. A namespace prefix, as in xlink:href, is left out.
	linkAttributes = []string{"href", "action", "formaction", "src", "background", "poster", "data", "lowsrc", "dynsrc", "longdesc", "cite", "codebase"}
	listAttributes = []string{"srcset", "imagesrcset", "ping"}
	// rawText are the elements whose content is text, tags included;
	// noscript is one only to a client that runs scripts.
	rawText = []string{"textarea", "title", "xmp", "plaintext", "iframe", "noembed", "noframes", "noscript", "style", "script"}
	// cssURL and cssString are the two ways a style sheet names an address.
	cssURL    = regexp.MustCompile(`(?i)url\(\s*["']?([^"')]*)`)
	cssString = regexp.MustCompile(`(?i)["']\s*((?:(?:https?|ftp):[/\\]*|[/\\]{2,})[^"'/\\\s][^"']*)["']`)
	cssEscape = regexp.MustCompile(`\\(?:[0-9a-fA-F]{1,6}[ \t\r\n\f]?|\r?\n|[^\r\n])`)
	// refresh is what comes before the address in a meta refresh.
	refresh = regexp.MustCompile(`(?i)^[\s\d.;,]*(?:url\s*=\s*)?["']?`)
	// foreign starts the elements inside which style and script hold markup.
	foreign = regexp.MustCompile(`(?i)<(svg|math)[\s/>]`)
	// generated is text a style sheet puts on the page.
	generated = regexp.MustCompile(`(?i)content\s*:\s*("[^"]*"|'[^']*')`)
	blank     = regexp.MustCompile(`[ \t\f\r\n]+`)
	manyLines = regexp.MustCompile(`\n(?: ?\n){2,}`)
	aroundEnd = regexp.MustCompile(` *\n *`)
)

// visibleText returns the text of an HTML part and the hosts it links to or
// loads something from.
func visibleText(s string) (string, []string, error) {
	var out strings.Builder
	hosts := []string{}
	markup := foreign.MatchString(s)
	literal := func(t string) { out.WriteString(blank.ReplaceAllString(t, " ")) }
	write := func(t string) { literal(html.UnescapeString(t)) }
	link := func(links ...string) error {
		for _, l := range links {
			h, err := linkHost(l)
			if err != nil {
				return err
			}
			if h != "" {
				hosts = append(hosts, h)
			}
		}
		return nil
	}
	// ends are the regions this reader reads as markup and another client may
	// skip or show as text, by what opened them, each with len(s) at its end.
	// A tag or comment that runs across an end hides from this reader what the
	// other client shows.
	ends := map[string]int{}
	token := 0
	pass := func() error {
		for name, end := range ends {
			if token > end && len(s) < end {
				return refused("a tag or comment in the HTML part starts inside a <%s> element and ends after it, which mail clients read apart; close it inside", name)
			}
			if len(s) <= end {
				delete(ends, name)
			}
		}
		return nil
	}
	for len(s) > 0 {
		if err := pass(); err != nil {
			return "", nil, err
		}
		i := strings.IndexByte(s, '<')
		if i < 0 {
			write(s)
			break
		}
		write(s[:i])
		s = s[i:]
		token = len(s)
		switch {
		case strings.HasPrefix(s, "<!--[if"):
			// Outlook shows what a conditional comment holds, so it is read
			// as markup; its "<![endif]-->" then reads as a bogus comment.
			if _, inside := ends["!--"]; !inside {
				if _, rest, ok := strings.Cut(s, "-->"); ok {
					ends["!--"] = len(rest)
				}
			}
			_, s = cutAt(s, ">", write)
			out.WriteByte('\n')
		case strings.HasPrefix(s, "<!--"):
			s = afterComment(s[4:], write)
		case strings.HasPrefix(s, "<![CDATA["):
			// Text inside svg and math, a comment elsewhere.
			t, rest, _ := strings.Cut(s[len("<![CDATA["):], "]]>")
			write(t)
			s = rest
		case len(s) > 1 && letter(s[1]) || len(s) > 2 && s[1] == '/' && letter(s[2]):
			t, rest, ok := readTag(s)
			if !ok {
				write(s)
				s = ""
				break
			}
			s = rest
			switch {
			case slices.Contains(breaks, t.name):
				out.WriteByte('\n')
			case slices.Contains(spaces, t.name):
				out.WriteByte(' ')
			}
			if t.end {
				continue
			}
			for _, a := range t.attrs {
				if slices.Contains(shownAttributes, a.name) && strings.TrimSpace(a.value) != "" {
					write(" " + a.value + " ")
				}
				if t.name == "input" && a.name == "value" {
					write(" " + a.value + " ")
				}
				if a.name == "srcdoc" {
					return "", nil, refused("the HTML part holds a page inside a srcdoc attribute; put its content in the message itself")
				}
				if err := link(t.links(a)...); err != nil {
					return "", nil, err
				}
			}
			if _, inside := ends[t.name]; inside || !slices.Contains(rawText, t.name) {
				continue
			}
			raw, rest := cutRaw(s, t.name)
			// Inside svg and math these elements hold markup.
			again := markup || t.name == "noscript"
			switch t.name {
			case "plaintext":
				raw, rest = s, ""
				literal(raw)
			case "textarea", "title":
				write(raw)
			case "noscript":
			case "style", "script":
				if rest == "" && !again {
					write(raw)
				}
				if t.name == "style" {
					css := raw
					if again {
						css += "\n" + html.UnescapeString(raw)
					}
					if err := link(cssLinks(css)...); err != nil {
						return "", nil, err
					}
					for _, m := range generated.FindAllStringSubmatch(raw, -1) {
						if t := strings.Trim(m[1], `"'`); strings.TrimSpace(t) != "" {
							write(" " + t + " ")
						}
					}
				}
			default:
				literal(raw)
			}
			if again && strings.Contains(raw, "<") {
				ends[t.name] = len(rest)
				continue
			}
			// What a style or script in svg or math holds is text.
			if again && (t.name == "style" || t.name == "script" || t.name == "noscript") {
				write(raw)
			}
			s = rest
		case len(s) > 1 && (s[1] == '!' || s[1] == '?' || s[1] == '/'):
			// A doctype or a bogus comment ends at the next ">".
			_, s = cutAt(s, ">", write)
		default:
			out.WriteByte('<')
			s = s[1:]
		}
	}
	if err := pass(); err != nil {
		return "", nil, err
	}
	t := aroundEnd.ReplaceAllString(blankRuns(out.String()), "\n")
	return strings.TrimSpace(manyLines.ReplaceAllString(t, "\n\n")), hosts, nil
}

// blankRuns joins runs of spaces and keeps line ends.
func blankRuns(s string) string {
	var out strings.Builder
	space := false
	for _, r := range s {
		if r == ' ' {
			space = true
			continue
		}
		if space {
			out.WriteByte(' ')
			space = false
		}
		out.WriteRune(r)
	}
	return out.String()
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func blankByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// cutAt splits s after the first end. Without one it writes s, which holds
// text a lenient client may show, and returns nothing left.
func cutAt(s, end string, write func(string)) (string, string) {
	before, after, ok := strings.Cut(s, end)
	if !ok {
		write(s)
		return "", ""
	}
	return before, after
}

// afterComment returns what follows the comment that starts after "<!--".
func afterComment(s string, write func(string)) string {
	for _, short := range []string{">", "->"} {
		if rest, ok := strings.CutPrefix(s, short); ok {
			return rest
		}
	}
	comment, rest := cutAt(s, "-->", write)
	if i := strings.Index(comment, "--!>"); i >= 0 {
		return s[i+len("--!>"):]
	}
	return rest
}

// cutRaw returns the raw text of the element name and what follows from its
// end tag on.
func cutRaw(s, name string) (string, string) {
	for i := 0; i < len(s); i++ {
		if s[i] != '<' || len(s) < i+2+len(name) || s[i+1] != '/' || !strings.EqualFold(s[i+2:i+2+len(name)], name) {
			continue
		}
		if end := i + 2 + len(name); end == len(s) || blankByte(s[end]) || s[end] == '/' || s[end] == '>' {
			return s[:i], s[i:]
		}
	}
	return s, ""
}

type attribute struct{ name, value string }

type tag struct {
	name  string
	end   bool
	attrs []attribute
}

// links returns the addresses attribute a of t opens or loads.
func (t tag) links(a attribute) []string {
	v := html.UnescapeString(a.value)
	name := a.name[strings.LastIndexByte(a.name, ':')+1:]
	switch {
	case slices.Contains(linkAttributes, name):
		return []string{v}
	case slices.Contains(listAttributes, name):
		out := strings.Fields(v)
		for i := range out {
			out[i] = strings.Trim(out[i], ",")
		}
		return out
	case name == "style":
		return cssLinks(v)
	case t.name == "meta" && name == "content" &&
		slices.ContainsFunc(t.attrs, func(a attribute) bool {
			return a.name == "http-equiv" && strings.EqualFold(strings.TrimSpace(html.UnescapeString(a.value)), "refresh")
		}):
		return []string{refresh.ReplaceAllString(v, "")}
	}
	// An svg attribute such as fill takes a style sheet's url().
	var out []string
	for _, m := range cssURL.FindAllStringSubmatch(v, -1) {
		out = append(out, m[1])
	}
	return out
}

// cssLinks returns the addresses a style sheet names, its escapes decoded.
func cssLinks(css string) []string {
	css = cssEscape.ReplaceAllStringFunc(css, func(e string) string {
		if n, err := strconv.ParseUint(strings.TrimSpace(e[1:]), 16, 32); err == nil {
			return string(rune(n))
		}
		return strings.Trim(e[1:], "\r\n")
	})
	var out []string
	for _, re := range []*regexp.Regexp{cssURL, cssString} {
		for _, m := range re.FindAllStringSubmatch(css, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// readTag reads the tag s starts with and returns what follows it, or false
// for a tag that never ends.
func readTag(s string) (tag, string, bool) {
	var t tag
	i := 1
	if s[i] == '/' {
		t.end = true
		i++
	}
	start := i
	for i < len(s) && !blankByte(s[i]) && s[i] != '/' && s[i] != '>' {
		i++
	}
	t.name = strings.ToLower(s[start:i])
	for {
		for i < len(s) && (blankByte(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) {
			return t, "", false
		}
		if s[i] == '>' {
			return t, s[i+1:], true
		}
		// A "=" that starts a name belongs to it.
		start = i
		i++
		for i < len(s) && !blankByte(s[i]) && s[i] != '/' && s[i] != '>' && s[i] != '=' {
			i++
		}
		a := attribute{name: strings.ToLower(s[start:i])}
		for i < len(s) && blankByte(s[i]) {
			i++
		}
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && blankByte(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				quote := s[i]
				i++
				end := strings.IndexByte(s[i:], quote)
				if end < 0 {
					return t, "", false
				}
				a.value = s[i : i+end]
				i += end + 1
			} else {
				start = i
				for i < len(s) && !blankByte(s[i]) && s[i] != '>' {
					i++
				}
				a.value = s[start:i]
			}
		}
		t.attrs = append(t.attrs, a)
	}
}

var linkScheme = regexp.MustCompile(`^(?i)(https?|ftp):`)

// linkHost returns the host a link leads to as a browser reads it, "" for a
// link with no host, such as a mail address or an anchor.
func linkHost(link string) (string, error) {
	link = strings.TrimFunc(link, func(r rune) bool { return r <= ' ' })
	link = strings.NewReplacer("\t", "", "\n", "", "\r", "", `\`, "/").Replace(link)
	rest := link
	if m := linkScheme.FindString(link); m != "" {
		rest = link[len(m):]
	} else if !strings.HasPrefix(link, "//") {
		return "", nil
	}
	rest = strings.TrimLeft(rest, "/")
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	u, err := url.Parse("https://" + rest[strings.LastIndexByte(rest, '@')+1:])
	if err != nil || u.Hostname() == "" {
		return "", refused("a link in the HTML part has a host scro cannot read; write it as https://host/path")
	}
	return strings.ToLower(u.Hostname()), nil
}
