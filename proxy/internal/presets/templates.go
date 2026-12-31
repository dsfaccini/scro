package presets

import (
	"regexp"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// A host template is a host of a preset that holds host params, each a whole
// label such as {r} in bedrock-runtime.{r}.amazonaws.com, or the start of a
// label before a literal "-" suffix, such as {l} in
// {l}-aiplatform.googleapis.com. The vault page
// fills each in from what the person picks (assets/dotenv.js fillPreset), and
// credential.put sees only real hosts. A preset's HostParams name the params
// and the pattern each value matches.

// The host params of the preset aws, a region and a bucket name; of the
// preset gcp, a Google Cloud location; of the preset azure, a Key Vault's
// name; of the preset ss-broker, the whole host a person names; and of the
// preset cloudflare-r2, a Cloudflare account id.
const (
	RegionParam   = "r"
	BucketParam   = "b"
	LocationParam = "l"
	VaultParam    = "v"
	HostParam     = "h"
	AccountParam  = "a"
)

// hostTemplate is the template that is a whole host, dots and all: every
// deployment of the service runs on a host of its own.
const hostTemplate = "{" + HostParam + "}"

// AnyHost reports whether p's hosts are whatever host a person names. Such a
// preset is told by its credentials' gate, never by their hosts (Of).
func (p Preset) AnyHost() bool {
	_, ok := p.HostParams[HostParam]
	return ok
}

// paramOf returns the host param a template label names and the literal
// suffix after it, "" or one that starts with "-"; "", "" for a literal label.
func paramOf(label string) (param, suffix string) {
	end := strings.IndexByte(label, '}')
	if len(label) < 3 || label[0] != '{' || end < 2 {
		return "", ""
	}
	suffix = label[end+1:]
	if suffix != "" && (suffix[0] != '-' || len(suffix) < 2 || strings.ContainsAny(suffix, "{}")) {
		return "", ""
	}
	return label[1:end], suffix
}

// templateService is the first label of a host template that is not a whole
// host param, with a param before its suffix dropped: for the preset aws, the
// service model, as in {b}.s3.{r}.amazonaws.com; for the preset gcp,
// aiplatform in {l}-aiplatform.googleapis.com.
func templateService(host string) string {
	labels := strings.Split(host, ".")
	for _, l := range labels {
		param, suffix := paramOf(l)
		if param == "" {
			if len(labels) == 3 && labels[1] == "googleapis" && labels[2] == "com" {
				if rest, ok := strings.CutPrefix(l, "us-"); ok {
					return rest
				}
				if rest, ok := strings.CutPrefix(l, "eu-"); ok {
					return rest
				}
			}
			return l
		}
		if suffix != "" {
			return suffix[1:]
		}
	}
	return ""
}

// hostTemplates returns the distinct hosts p's allow rules, deny rules and
// injections name, templates and real hosts alike, in that order.
func (p Preset) hostTemplates() []string {
	var out []string
	add := func(h string) {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	for _, r := range p.Allow {
		add(r.Host)
	}
	for _, r := range p.Ask {
		add(r.Host)
	}
	for _, r := range p.Deny {
		add(r.Host)
	}
	for _, i := range p.Inject {
		add(i.Host)
	}
	return out
}

// bind returns the values host, a host name or host:443 in any case, fills
// template with, or false when it does not fill it. A literal host binds no
// value.
func (p Preset) bind(template, host string) (map[string]string, bool) {
	if template == hostTemplate {
		name := strings.TrimSuffix(strings.ToLower(host), ":443")
		re, err := regexp.Compile(p.HostParams[HostParam])
		if !p.AnyHost() || len(name) > 253 || err != nil || !re.MatchString(name) {
			return nil, false
		}
		return map[string]string{HostParam: name}, true
	}
	tl := strings.Split(template, ".")
	hl := strings.Split(strings.TrimSuffix(strings.ToLower(host), ":443"), ".")
	if len(tl) != len(hl) {
		return nil, false
	}
	values := map[string]string{}
	for i, l := range tl {
		param, suffix := paramOf(l)
		if param == "" {
			if l != hl[i] {
				return nil, false
			}
			continue
		}
		pattern, ok := p.HostParams[param]
		if !ok {
			return nil, false
		}
		v, ok := strings.CutSuffix(hl[i], suffix)
		re, err := regexp.Compile(pattern)
		if !ok || err != nil || !re.MatchString(v) {
			return nil, false
		}
		values[param] = v
	}
	return values, true
}

// names reports whether host, as bind takes it, is one of p's hosts or fills
// one of its host templates.
func (p Preset) names(host string) bool {
	for _, t := range p.hostTemplates() {
		if _, ok := p.bind(t, host); ok {
			return true
		}
	}
	return false
}

// ParamValues returns, per host param, the distinct values the hosts of
// allow fill p's host templates with, in rule order: the regions and bucket
// names a credential from the preset aws names.
func (p Preset) ParamValues(allow []allowlist.Rule) map[string][]string {
	out := map[string][]string{}
	templates := p.hostTemplates()
	for _, r := range allow {
		// A host that is already a literal host of the preset (such as
		// us-speech.googleapis.com, which the preset always includes) does not
		// bind a parameterized template ({l}-speech.googleapis.com).
		isLiteral := false
		for _, t := range templates {
			if !strings.Contains(t, "{") {
				if _, ok := p.bind(t, r.Host); ok {
					isLiteral = true
					break
				}
			}
		}
		if isLiteral {
			continue
		}
		for _, t := range templates {
			values, ok := p.bind(t, r.Host)
			if !ok {
				continue
			}
			for param, v := range values {
				if !slices.Contains(out[param], v) {
					out[param] = append(out[param], v)
				}
			}
		}
	}
	return out
}

// globalForm reports whether host, a template without {r}, is another of
// p's templates with its {r} label dropped: a global host, such as
// s3.amazonaws.com, which the sigv4 host table signs for sigv4.GlobalRegion
// only.
func (p Preset) globalForm(host string) bool {
	for _, t := range p.hostTemplates() {
		labels := strings.Split(t, ".")
		if i := slices.Index(labels, "{"+RegionParam+"}"); i >= 0 && strings.Join(slices.Delete(labels, i, i+1), ".") == host {
			return true
		}
	}
	return false
}

// fillHost returns the hosts template becomes for values: one per
// combination of the values of the params it holds, none when a param it
// holds has no value. A global form becomes its host only when the regions
// hold sigv4.GlobalRegion.
func (p Preset) fillHost(template string, values map[string][]string) []string {
	if !strings.Contains(template, "{"+RegionParam+"}") && p.globalForm(template) && !slices.Contains(values[RegionParam], sigv4.GlobalRegion) {
		return nil
	}
	hosts := []string{""}
	for _, l := range strings.Split(template, ".") {
		choices := []string{l}
		if param, suffix := paramOf(l); param != "" {
			choices = nil
			for _, v := range values[param] {
				choices = append(choices, v+suffix)
			}
		}
		var next []string
		for _, h := range hosts {
			for _, c := range choices {
				if h == "" {
					next = append(next, c)
				} else {
					next = append(next, h+"."+c)
				}
			}
		}
		hosts = next
	}
	return hosts
}

// Fill returns p with every host template filled in for values, the
// values of each host param, on the services named, every service when
// services is nil: the rules a credential from p holds. The vault page fills
// a preset the same way (assets/dotenv.js fillPreset, pinned by
// docs/testdata/host_templates.json); the proxy process never fills one, so
// only tests call this.
func (p Preset) Fill(values map[string][]string, services []string) Preset {
	keep := func(host string) bool {
		return services == nil || slices.Contains(services, templateService(host))
	}
	rules := func(in []allowlist.Rule) []allowlist.Rule {
		out := []allowlist.Rule{}
		seen := map[string]bool{}
		for _, r := range in {
			if !keep(r.Host) {
				continue
			}
			for _, h := range p.fillHost(r.Host, values) {
				key := h + "\x00" + strings.Join(r.Methods, ",") + "\x00" + r.Path
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, rule(h, r.Methods, r.Path))
			}
		}
		return out
	}
	p.Allow, p.Deny = rules(p.Allow), rules(p.Deny)
	var inject []store.Injection
	seenInject := map[string]bool{}
	for _, in := range p.Inject {
		if !keep(in.Host) {
			continue
		}
		for _, h := range p.fillHost(in.Host, values) {
			key := h + "\x00" + string(in.Scheme) + "\x00" + in.Name
			if seenInject[key] {
				continue
			}
			seenInject[key] = true
			inject = append(inject, store.Injection{Host: h, Scheme: in.Scheme, Name: in.Name})
		}
	}
	p.Inject = inject
	return p
}

// The params of the preset azure's setup lines, which its credentials' own
// members fill: the service principal's tenant id and client id.
const (
	tenantParam = "tenant"
	clientParam = "client"
)

// SetupFor returns p's setup lines for credentials whose host params take
// values: a line that holds a host param, such as AWS_REGION={r}, is filled
// when the param takes exactly one value, and left out otherwise, since one
// line cannot set two regions.
func (p Preset) SetupFor(values map[string][]string) []string {
	var out []string
	for _, line := range p.Setup {
		filled, ok := fillLine(line, values)
		if ok {
			out = append(out, filled)
		}
	}
	return out
}

var lineParam = regexp.MustCompile(`\{([a-z]+)\}`)

func fillLine(line string, values map[string][]string) (string, bool) {
	ok := true
	filled := lineParam.ReplaceAllStringFunc(line, func(m string) string {
		v := values[m[1:len(m)-1]]
		if len(v) != 1 {
			ok = false
			return m
		}
		return v[0]
	})
	return filled, ok
}
