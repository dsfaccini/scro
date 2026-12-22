package workspace

import (
	"html"
	"net/url"
	"regexp"
	"slices"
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
	linkAttributes  = []string{"href", "action", "formaction", "xlink:href"}
	// foreign starts the elements inside which style and script hold markup.
	foreign = regexp.MustCompile(`(?i)<(svg|math)[\s/>]`)
	// generated is text a style sheet puts on the page.
	generated = regexp.MustCompile(`(?i)content\s*:\s*("[^"]*"|'[^']*')`)
	blank     = regexp.MustCompile(`[ \t\f\r\n]+`)
	manyLines = regexp.MustCompile(`\n(?: ?\n){2,}`)
	aroundEnd = regexp.MustCompile(` *\n *`)
)

// visibleText returns the text of an HTML part and the hosts it links to.
func visibleText(s string) (string, []string, error) {
	var out strings.Builder
	hosts := []string{}
	markup := foreign.MatchString(s)
	write := func(t string) { out.WriteString(blank.ReplaceAllString(html.UnescapeString(t), " ")) }
	for len(s) > 0 {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			write(s)
			break
		}
		write(s[:i])
		s = s[i:]
		switch {
		case strings.HasPrefix(s, "<!--[if"):
			// Outlook shows what a conditional comment holds, so it is read
			// as markup; its "<![endif]-->" then reads as a bogus comment.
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
				if slices.Contains(linkAttributes, a.name) && t.name != "link" && t.name != "base" {
					h, err := linkHost(html.UnescapeString(a.value))
					if err != nil {
						return "", nil, err
					}
					if h != "" {
						hosts = append(hosts, h)
					}
				}
			}
			if (t.name == "style" || t.name == "script") && !markup {
				var raw string
				if raw, s = cutRaw(s, t.name); s == "" {
					write(raw)
				}
				if t.name == "style" {
					for _, m := range generated.FindAllStringSubmatch(raw, -1) {
						if t := strings.Trim(m[1], `"'`); strings.TrimSpace(t) != "" {
							write(" " + t + " ")
						}
					}
				}
			}
		case len(s) > 1 && (s[1] == '!' || s[1] == '?' || s[1] == '/'):
			// A doctype or a bogus comment ends at the next ">".
			_, s = cutAt(s, ">", write)
		default:
			out.WriteByte('<')
			s = s[1:]
		}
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
