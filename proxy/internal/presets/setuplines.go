package presets

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// The setup lines (D161, D163): the lines an agent machine's env file holds
// after its HTTPS_PROXY line, for the credentials its token may use. The vault
// page prints them (assets/dotenv.js setupLinesFor), and the agent host serves
// them with a legacy bundle line (GET /v1/setup-lines, C220).
// docs/testdata/setup_lines.json pins the printed form.
// The intake's result holds their preset and placeholder lines.

// The shapes the setup lines print, as the vault page prints them, so a
// pasted line is one assignment.
var (
	// PlaceholderShape is a placeholder value a setup line prints (C106, C-jwt-shaped-placeholders).
	PlaceholderShape = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,256}$`)
	// SetupLineShape is a preset's setup line, filled: one assignment of an
	// upper-case name. A placeholder line takes any D150 name (PlaceholderLine).
	SetupLineShape = regexp.MustCompile(`^export ([A-Z_][A-Z0-9_]*)=("\$[A-Z_]+"|[A-Za-z0-9_.-]+)$`)
	envNameShape   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	setupNameShape = regexp.MustCompile(`^export ([A-Z_][A-Z0-9_]*)=`)
	credentialID   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	caHashShape    = regexp.MustCompile(`^[0-9a-f]{8}$`)
)

// CALines are the setup lines before NO_PROXY: the CA bundle, the system
// roots when available, plus the proxy CA, written to an exclusive temporary
// file and renamed into place (C-atomic-ca-bundle); SSL_CERT_FILE;
// SSL_CERT_DIR, the hashed directory curl checks the proxy listener against, only with a CA hash
// (C202); REQUESTS_CA_BUNDLE; NODE_EXTRA_CA_CERTS; NODE_USE_ENV_PROXY,
// unless the environment holds one (C203).
func CALines(caHash string) []string {
	return caLines(caHash, `(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :`)
}

func caLines(caHash, bundleLine string) []string {
	lines := []string{
		`roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem`,
		bundleLine,
		`export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"`,
	}
	if caHashShape.MatchString(caHash) {
		lines = append(lines, `export SSL_CERT_DIR="$HOME/.config/scro/certs"`)
	}
	return append(lines,
		`export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"`,
		`export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"`,
		`export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"`,
	)
}

// refusedEnvNames and refusedEnvPrefixes are the names no placeholder line
// sets, in any case, since zsh ties path to PATH (C204,
// docs/testdata/refused_env_names.json): with any value a placeholder can
// hold, each turns a TLS check off or points trust at a file, or makes a
// shell, git, the dynamic loader or an interpreter run a file or a command.
// The vault page refuses them as placeholder names (vault.js refusedEnvName),
// and so does every action that gives placeholder names (C208).
var (
	refusedEnvNames = map[string]bool{
		"BASH_ENV": true, "CURL_CA_BUNDLE": true, "CURL_HOME": true, "EDITOR": true, "ENV": true,
		"FPATH": true, "GCONV_PATH": true, "GH_CONFIG_DIR": true, "GIT_ASKPASS": true,
		"GIT_COMMON_DIR": true, "GIT_DIR": true, "GIT_EDITOR": true, "GIT_EXEC_PATH": true,
		"GIT_EXTERNAL_DIFF": true, "GIT_PAGER": true, "GIT_PROXY_COMMAND": true,
		"GIT_SEQUENCE_EDITOR": true, "GIT_SSH": true, "GIT_SSH_COMMAND": true, "GIT_SSL_CAPATH": true,
		"GIT_SSL_NO_VERIFY": true, "GIT_TEMPLATE_DIR": true, "HOME": true, "LD_AUDIT": true,
		"LD_LIBRARY_PATH": true, "LD_PRELOAD": true, "NODE_OPTIONS": true,
		"NODE_REPL_EXTERNAL_MODULE": true, "NODE_TLS_REJECT_UNAUTHORIZED": true, "NPM_CONFIG_CAFILE": true,
		"NPM_CONFIG_STRICT_SSL": true, "NPM_CONFIG_USERCONFIG": true, "PAGER": true, "PATH": true,
		"PERL5LIB": true, "PERL5OPT": true, "PERLLIB": true, "PIP_CERT": true, "PIP_CONFIG_FILE": true,
		"PIP_TRUSTED_HOST": true, "PROMPT_COMMAND": true, "PYTHONHOME": true, "PYTHONHTTPSVERIFY": true,
		"PYTHONPATH": true, "PYTHONSTARTUP": true, "PYTHONUSERBASE": true, "RUBYLIB": true,
		"RUBYOPT": true, "SHELL": true, "SSH_ASKPASS": true, "UV_INSECURE_HOST": true, "VISUAL": true,
		"WGETRC": true, "XDG_CONFIG_HOME": true, "ZDOTDIR": true,
	}
	refusedEnvPrefixes = []string{"DYLD_", "GIT_CONFIG"}
)

// CheckEnv checks placeholder names a credential, an offer or a credential
// request gives a key: store.ValidateEnv, and none that no placeholder may
// take (C204). It runs on what a person or an agent sends, never on
// state.json at load or the audit log at verify, where a name stored before
// C204 would stop serve.
func CheckEnv(env []string) error {
	if err := store.ValidateEnv(env); err != nil {
		return err
	}
	for _, name := range env {
		if RefusedEnvName(name) {
			return fmt.Errorf("env: no placeholder takes %s: with any value it can turn a TLS check off, or make a shell, git, the loader or an interpreter run a file (C204); use the name the CLI or SDK reads its key from", name)
		}
	}
	return nil
}

// RefusedEnvName reports whether no placeholder line may set name.
func RefusedEnvName(name string) bool {
	upper := strings.ToUpper(name)
	if refusedEnvNames[upper] {
		return true
	}
	for _, p := range refusedEnvPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

// SetupNames are the names the setup lines set themselves, upper case: a
// placeholder line for one would undo that setting. A line that holds a host
// param, such as AWS_REGION={r}, sets its name too.
func SetupNames() map[string]bool {
	names := map[string]bool{"HTTPS_PROXY": true, "NO_PROXY": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "REQUESTS_CA_BUNDLE": true, "NODE_EXTRA_CA_CERTS": true, "NODE_USE_ENV_PROXY": true}
	for _, p := range All() {
		for _, l := range p.Setup {
			if m := setupNameShape.FindStringSubmatch(l); m != nil {
				names[m[1]] = true
			}
		}
	}
	return names
}

// PlaceholderOf is the value the setup lines give credential c's placeholder
// names: its own placeholder in the D163 shape; else, for one stored before
// placeholders, one Pydantic AI Gateway region's (gatewayPlaceholder), else
// that of the first preset naming one of its hosts that sets its own, else
// DefaultPlaceholder.
func PlaceholderOf(c store.Credential) string {
	if PlaceholderShape.MatchString(c.Placeholder) {
		return c.Placeholder
	}
	var hosts []string
	for _, r := range slices.Concat(c.Allow, c.Ask) {
		hosts = append(hosts, r.Host)
	}
	if g := gatewayPlaceholder(hosts); PlaceholderShape.MatchString(g) {
		return g
	}
	for _, p := range Of(c) {
		if v := p.PlaceholderValue(); v != DefaultPlaceholder && PlaceholderShape.MatchString(v) {
			return v
		}
	}
	return DefaultPlaceholder
}

// pydanticGatewayRegion returns the Pydantic AI Gateway region encoded by
// host, or "" when host is not a Pydantic AI Gateway host.
func pydanticGatewayRegion(host string) string {
	h := host
	if canon, err := allowlist.CanonicalHost(host); err == nil {
		h = canon
	}
	if name, _, err := net.SplitHostPort(h); err == nil {
		h = name
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	switch {
	case h == "gateway.pydantic.info":
		return "staging"
	case strings.HasPrefix(h, "gateway-") && strings.HasSuffix(h, ".pydantic.dev"):
		r := strings.TrimSuffix(strings.TrimPrefix(h, "gateway-"), ".pydantic.dev")
		if r == "" || strings.HasPrefix(r, "staging") || strings.Trim(r, "abcdefghijklmnopqrstuvwxyz") != "" {
			return ""
		}
		return r
	default:
		return ""
	}
}

func isPydanticGatewayHost(host string) bool {
	return pydanticGatewayRegion(host) != ""
}

// gatewayPlaceholder is pylf_v1_{region}_scro for hosts that are all one
// region's Pydantic AI Gateway host, from which pydantic-ai infers that host
// as from a real key; else "" (assets/dotenv.js gatewayPlaceholder).
func gatewayPlaceholder(hosts []string) string {
	region := ""
	for _, h := range hosts {
		r := pydanticGatewayRegion(h)
		if r == "" {
			return ""
		}
		if region != "" && r != region {
			return ""
		}
		region = r
	}
	if region == "" {
		return ""
	}
	return "pylf_v1_" + region + "_scro"
}

// ReleaseAssetsHost is GitHub's public release-asset CDN host, placed in
// NO_PROXY so clients download public release bytes directly after the proxy
// validates the initial anonymous redirect from github.com.
const ReleaseAssetsHost = "release-assets.githubusercontent.com"

// OverlapsReleaseAssetsHost reports whether host (with or without a port or
// trailing dot) matches ReleaseAssetsHost under curl's NO_PROXY suffix rules:
// the exact host or any subdomain on any port.
func OverlapsReleaseAssetsHost(host string) bool {
	name := strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndexByte(name, ':'); i >= 0 && strings.Count(name, ":") == 1 {
		name = name[:i]
	}
	name = strings.TrimSuffix(name, ".")
	return name == ReleaseAssetsHost || strings.HasSuffix(name, "."+ReleaseAssetsHost)
}

// CredentialOverlapsReleaseAssets reports whether any host named in c's allow,
// ask, deny or inject rules overlaps ReleaseAssetsHost.
func CredentialOverlapsReleaseAssets(c store.Credential) (string, bool) {
	for _, r := range slices.Concat(c.Allow, c.Ask, c.Deny) {
		if OverlapsReleaseAssetsHost(r.Host) {
			return r.Host, true
		}
	}
	for _, in := range c.Inject {
		if OverlapsReleaseAssetsHost(in.Host) {
			return in.Host, true
		}
	}
	return "", false
}

// AnyCredentialOverlapsReleaseAssets reports whether any credential in creds
// names a host that overlaps ReleaseAssetsHost.
func AnyCredentialOverlapsReleaseAssets(creds []store.Credential) bool {
	return slices.ContainsFunc(creds, func(c store.Credential) bool {
		_, ok := CredentialOverlapsReleaseAssets(c)
		return ok
	})
}

// NoProxyEntries are the entries of served, proxy.NoProxy, that the setup
// lines put in NO_PROXY: localhost, ::1, IPv4 prefixes, and ReleaseAssetsHost,
// so the line stays one assignment. It leaves out a prefix that holds one of
// hosts, a credential's allow/ask/deny/inject hosts with an optional port, when
// that is an IPv4 address, and leaves out ReleaseAssetsHost when any host
// overlaps it under curl's NO_PROXY suffix rules: the proxy process attaches
// the credential there. With 127.0.0.0/8 kept, 127.0.0.1 follows ::1, since
// Node matches NO_PROXY by name and exact address, never by prefix (C203). As
// vault.js noProxyEntries.
func NoProxyEntries(served, hosts []string) []string {
	var held []netip.Addr
	overlapsReleaseAssets := false
	for _, h := range hosts {
		if OverlapsReleaseAssetsHost(h) {
			overlapsReleaseAssets = true
		}
		if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Count(h, ":") == 1 {
			h = h[:i]
		}
		if a, err := netip.ParseAddr(h); err == nil && a.Is4() {
			held = append(held, a)
		}
	}
	var out []string
	for _, e := range served {
		if e == "localhost" || e == "::1" {
			out = append(out, e)
			continue
		}
		if e == ReleaseAssetsHost {
			if !overlapsReleaseAssets {
				out = append(out, e)
			}
			continue
		}
		p, err := netip.ParsePrefix(e)
		if err != nil || !p.Addr().Is4() || p.Masked().String() != e || slices.ContainsFunc(held, p.Contains) {
			continue
		}
		out = append(out, e)
	}
	if !slices.Contains(out, "127.0.0.0/8") {
		return out
	}
	named := func(e string) bool { return e == "localhost" || e == "::1" }
	var sorted []string
	for _, e := range out {
		if named(e) {
			sorted = append(sorted, e)
		}
	}
	sorted = append(sorted, "127.0.0.1")
	for _, e := range out {
		if !named(e) {
			sorted = append(sorted, e)
		}
	}
	return sorted
}

// PresetLines are preset p's setup lines for creds, the credentials it
// applies to, in the shapes the page prints: a line that holds a host param
// takes the one value their hosts fill it with, and one that holds a service
// principal's tenant or client id the one value their records hold. With
// comments, it adds the three the page prints that the lines cannot say: that
// several regions leave the region lines out, that several service principals
// leave theirs out, and that S3 needs path style or each bucket's host.
func PresetLines(p Preset, creds []store.Credential, comments bool) []string {
	values := map[string][]string{}
	s3 := false
	add := func(param string, vs ...string) {
		for _, v := range vs {
			if !slices.Contains(values[param], v) {
				values[param] = append(values[param], v)
			}
		}
	}
	for _, c := range creds {
		for param, vs := range p.ParamValues(c.Allow) {
			add(param, vs...)
		}
		if c.Azure != nil {
			add(tenantParam, c.Azure.TenantID)
			add(clientParam, c.Azure.ClientID)
		}
		s3 = s3 || slices.Contains(p.namedServices(c), "s3")
	}
	var lines []string
	for _, l := range p.SetupFor(values) {
		if SetupLineShape.MatchString(l) {
			lines = append(lines, l)
		}
	}
	if !comments {
		return lines
	}
	if regions := values[RegionParam]; len(regions) > 1 && slices.ContainsFunc(p.Setup, func(l string) bool { return strings.Contains(l, "{"+RegionParam+"}") }) {
		lines = append(lines, "# "+p.Title+": these credentials name several regions ("+strings.Join(regions, ", ")+"), so no region line: pass the region in code")
	}
	if len(values[clientParam]) > 1 {
		lines = append(lines, "# "+p.Title+": these credentials name several service principals ("+strings.Join(values[clientParam], ", ")+"), so no AZURE_CLIENT_ID line: set it beside the placeholder you use")
	}
	if p.Name == "aws" && s3 {
		lines = append(lines, "# S3: scro setup aws writes addressing_style = path under s3 in ~/.aws/config; without it, add that by hand or each bucket's host to the credential")
	}
	return lines
}

// namedServices lists the services of p's host templates the hosts of c's
// allow rules fill.
func (p Preset) namedServices(c store.Credential) []string {
	var out []string
	for _, t := range p.hostTemplates() {
		for _, r := range c.Allow {
			if _, ok := p.bind(t, r.Host); ok && !slices.Contains(out, templateService(t)) {
				out = append(out, templateService(t))
			}
		}
	}
	return out
}

// PlaceholderLine is the line that sets name to value, or "" when the setup
// lines never print it: a name outside the D150 rule, one the setup lines set
// themselves (reserved), one no placeholder may take (C204), or a value
// outside the placeholder shape.
func PlaceholderLine(name, value string, reserved map[string]bool) string {
	if !envNameShape.MatchString(name) || reserved[strings.ToUpper(name)] || RefusedEnvName(name) || !PlaceholderShape.MatchString(value) {
		return ""
	}
	return "export " + name + "=" + value
}

// SetupLines are the setup lines after HTTPS_PROXY for a token over creds,
// its credentials as stored, in its list's order: CALines; NO_PROXY and
// no_proxy (NoProxyEntries); the lines of each preset a credential is on,
// once, with PresetLines' comments; a comment for each credential with no
// placeholder names; then one placeholder line per name, the first one of a
// name winning (PlaceholderLine), with an identifier field's own value in
// place of the placeholder (store.Credential.EnvValue).
func SetupLines(creds []store.Credential, caHash string, noProxy []string) []string {
	return setupLines(CALines(caHash), creds, noProxy)
}

// RefreshSetupLines keeps GET /v1/setup-lines compatible with released CLIs
// that require an exact match for the bundle line. New CLIs replace it locally.
func RefreshSetupLines(creds []store.Credential, caHash string, noProxy []string) []string {
	const legacyBundleLine = `cat "$roots" "$HOME/.config/scro/ca.pem" > "$HOME/.config/scro/ca-bundle.pem.$$"; mv -f "$HOME/.config/scro/ca-bundle.pem.$$" "$HOME/.config/scro/ca-bundle.pem"`
	return setupLines(caLines(caHash, legacyBundleLine), creds, noProxy)
}

func setupLines(lines []string, creds []store.Credential, noProxy []string) []string {
	var hosts []string
	for _, c := range creds {
		for _, r := range slices.Concat(c.Allow, c.Ask, c.Deny) {
			hosts = append(hosts, r.Host)
		}
		for _, in := range c.Inject {
			hosts = append(hosts, in.Host)
		}
	}
	if entries := NoProxyEntries(noProxy, hosts); len(entries) > 0 {
		lines = append(lines, "export NO_PROXY="+strings.Join(entries, ","), `export no_proxy="$NO_PROXY"`)
	}
	add := func(l string) {
		if !slices.Contains(lines, l) {
			lines = append(lines, l)
		}
	}
	var named []Preset
	for _, c := range creds {
		for _, p := range Of(c) {
			if !slices.ContainsFunc(named, func(q Preset) bool { return q.Name == p.Name }) {
				named = append(named, p)
			}
		}
	}
	for _, p := range named {
		var on []store.Credential
		for _, c := range creds {
			if slices.ContainsFunc(Of(c), func(q Preset) bool { return q.Name == p.Name }) {
				on = append(on, c)
			}
		}
		for _, l := range PresetLines(p, on, true) {
			add(l)
		}
	}
	for _, c := range creds {
		if len(c.Env) == 0 && credentialID.MatchString(c.ID) {
			add := "add them with Edit placeholders under Credentials"
			if len(c.Fields) > 0 {
				add = "store it again with env=NAME after a field"
			}
			lines = append(lines, "# "+c.ID+" has no placeholder names: "+add)
		}
	}
	reserved := SetupNames()
	seen := map[string]bool{}
	for _, c := range creds {
		value := PlaceholderOf(c)
		for _, name := range c.Env {
			if l := PlaceholderLine(name, c.EnvValue(name, value), reserved); l != "" && !seen[name] {
				seen[name] = true
				lines = append(lines, l)
			}
		}
	}
	return lines
}

// TokenCredentials are the stored credentials of creds that tok may use, in
// its list's order: the credentials its setup lines are for.
func TokenCredentials(tok store.Token, creds []store.Credential) []store.Credential {
	var out []store.Credential
	for _, id := range tok.Credentials {
		if i := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == id }); i >= 0 {
			out = append(out, creds[i])
		}
	}
	return out
}

// TokenUses returns the first credential tok may use, in its list's order,
// on a host of the preset named preset: a credential request of that preset
// from tok with no names is answered (docs/design/key-onboarding.md §4.4).
func TokenUses(tok store.Token, creds []store.Credential, preset string) (store.Credential, bool) {
	return RequestAnswer(tok, creds, preset, nil)
}

// TokenUsesAll returns every credential tok may use, in its list's order, on
// a host of the preset named preset (docs/design/credential-prompts.md §4.1).
func TokenUsesAll(tok store.Token, creds []store.Credential, preset string) []store.Credential {
	var out []store.Credential
	for _, c := range TokenCredentials(tok, creds) {
		if slices.ContainsFunc(Of(c), func(p Preset) bool { return p.Name == preset }) {
			out = append(out, c)
		}
	}
	return out
}

// RequestAnswer returns the credential that answers a credential request
// from tok for a key of the preset named preset under names env with the
// default placeholder format: the first credential tok may use, in its list's
// order, on a host of that preset whose placeholder names hold every name of
// env; with no env, any (C222). Answered is read, never stored.
func RequestAnswer(tok store.Token, creds []store.Credential, preset string, env []string) (store.Credential, bool) {
	return RequestAnswerWithFormat(tok, creds, preset, env, store.PlaceholderFormatDefault)
}

// RequestAnswerWithFormat is RequestAnswer requiring the credential's stored
// placeholder format to match wantFormat after normalization.
func RequestAnswerWithFormat(tok store.Token, creds []store.Credential, preset string, env []string, wantFormat string) (store.Credential, bool) {
	for _, c := range TokenCredentials(tok, creds) {
		if slices.ContainsFunc(Of(c), func(p Preset) bool { return p.Name == preset }) &&
			!slices.ContainsFunc(env, func(name string) bool { return !slices.Contains(c.Env, name) }) &&
			store.MatchesPlaceholderFormat(c, wantFormat) {
			return c, true
		}
	}
	return store.Credential{}, false
}

// Answer returns the credential that answers a credential request from tok
// with the default placeholder format: for a names request (namesOf set), that
// credential once tok uses it and its placeholder names are env; else
// RequestAnswer's.
func Answer(tok store.Token, creds []store.Credential, preset string, env []string, namesOf string) (store.Credential, bool) {
	return AnswerWithFormat(tok, creds, preset, env, namesOf, store.PlaceholderFormatDefault)
}

// AnswerWithFormat is Answer requiring the credential's stored placeholder
// format to match wantFormat for preset key requests.
func AnswerWithFormat(tok store.Token, creds []store.Credential, preset string, env []string, namesOf, wantFormat string) (store.Credential, bool) {
	if namesOf == "" {
		return RequestAnswerWithFormat(tok, creds, preset, env, wantFormat)
	}
	for _, c := range TokenCredentials(tok, creds) {
		if c.ID == namesOf && slices.Equal(c.Env, env) {
			return c, true
		}
	}
	return store.Credential{}, false
}

// PresetOf is the name of the first preset whose hosts c's allow rules
// name, or Custom for none.
func PresetOf(c store.Credential) string {
	if named := Of(c); len(named) > 0 {
		return named[0].Name
	}
	return Custom
}

// NameHolder returns the first credential tok may use, other than of, whose
// placeholder names hold name and between which and of no gate picks
// (GatePicks): the one whose placeholder the setup lines would give name in
// place of of's.
func NameHolder(tok store.Token, creds []store.Credential, name string, of store.Credential) (store.Credential, bool) {
	for _, c := range TokenCredentials(tok, creds) {
		if c.ID != of.ID && slices.Contains(c.Env, name) && !GatePicks(c, of) {
			return c, true
		}
	}
	return store.Credential{}, false
}

// GatePicks reports whether a and b carry a gate that allows shared
// placeholder names. New gates default to placeholder selection and require
// distinct placeholder names; only GitHub (owner-based credential group) and
// AWS (compatibility with existing setup lines, C-aws-placeholder-selection)
// allow shared placeholder names.
func GatePicks(a, b store.Credential) bool {
	return a.Gate == b.Gate && (a.Gate == "github" || a.Gate == sigv4.Gate)
}

// ForRegions is p as a credential offer with regions fills it: a preset with
// host templates filled for regions, any other preset as it is.
func (p Preset) ForRegions(regions []string) Preset {
	if len(p.HostParams) == 0 {
		return p
	}
	return p.Fill(map[string][]string{p.OfferParam(): regions}, nil)
}

// OfferParam is the host param a credential offer's regions fill: the preset
// gcp's location {l}, the preset azure's vault name {v}, the preset
// ss-broker's host {h}, the preset cloudflare-r2's account id {a}, else the
// preset aws's region {r}.
func (p Preset) OfferParam() string {
	for _, param := range []string{LocationParam, VaultParam, HostParam, AccountParam} {
		if _, ok := p.HostParams[param]; ok {
			return param
		}
	}
	return RegionParam
}

// Custom is the name a credential offer carries for a service with no
// preset (scro add-key custom): the offer names its own hosts, rules,
// injections and placeholder names (C297). No preset takes the name.
const Custom = "custom"

// Named returns the preset whose name is name.
func Named(name string) (Preset, bool) {
	if name == Custom {
		return Preset{}, false
	}
	for _, p := range All() {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}
