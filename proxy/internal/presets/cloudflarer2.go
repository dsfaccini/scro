package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// CloudflareR2 returns the preset cloudflare-r2: the S3-compatible hosts of
// one Cloudflare account's R2, one per jurisdiction, for uploads over the
// 64 MiB that api.cloudflare.com takes through the proxy process. Every host
// signs with sigv4 and carries the gate cloudflare, which takes object
// uploads there and refuses every other operation (docs/design/cloudflare.md
// §7.8). The secret is {access key id}:{secret access key} of an R2 API
// token. Each call returns fresh slices.
// https://developers.cloudflare.com/r2/api/tokens/
func CloudflareR2() Preset {
	var allow []allowlist.Rule
	var inject []store.Injection
	for _, h := range []string{"{a}.r2.cloudflarestorage.com", "{a}.eu.r2.cloudflarestorage.com", "{a}.fedramp.r2.cloudflarestorage.com"} {
		allow = append(allow, rule(h, anyMethod, "/**"))
		inject = append(inject, store.Injection{Host: h, Scheme: store.SchemeSigV4})
	}
	return Preset{
		Name:   "cloudflare-r2",
		Title:  "Cloudflare R2",
		Allow:  allow,
		Deny:   []allowlist.Rule{},
		Inject: inject,
		// Names of their own, so an AWS credential on the same machine keeps
		// AWS_ACCESS_KEY_ID.
		Env:  []string{"R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"},
		Gate: cloudflare.Gate,
		Setup: []string{
			`export AWS_CA_BUNDLE="$SSL_CERT_FILE"`,
			"export AWS_REQUEST_CHECKSUM_CALCULATION=when_required",
			"export R2_ACCOUNT_ID={a}",
		},
		SecretPage: "https://dash.cloudflare.com/?to=/:account/r2/api-tokens",
		HostParams: map[string]string{AccountParam: sigv4.R2AccountPattern},
	}
}
