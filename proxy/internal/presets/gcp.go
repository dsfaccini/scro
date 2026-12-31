package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// The hosts of the preset gcp (docs/design/google-cloud.md §1, §5.1): the
// Google host table and Google's token host.
const (
	gcpVertex          = "aiplatform.googleapis.com"
	gcpVertexLocation  = "{l}-aiplatform.googleapis.com"
	gcpVertexUS        = "aiplatform.us.rep.googleapis.com"
	gcpVertexEU        = "aiplatform.eu.rep.googleapis.com"
	gcpSpeech          = "speech.googleapis.com"
	gcpSpeechUS        = "us-speech.googleapis.com"
	gcpSpeechEU        = "eu-speech.googleapis.com"
	gcpSpeechLocation  = "{l}-speech.googleapis.com"
	gcpStorage         = "storage.googleapis.com"
	gcpIAM             = "iam.googleapis.com"
	gcpResourceManager = "cloudresourcemanager.googleapis.com"
)

// GCP returns the preset gcp: Vertex AI and Speech-to-Text v2 on their global
// hosts, their us and eu multi-region hosts and the host of each location the
// person picks, Cloud Storage's JSON API, IAM and Resource Manager, every call
// classified by the gate gcp, plus Google's token host, which the proxy
// process answers itself. The secret is a Google root, an authorized_user or
// service_account file; the proxy process exchanges it for Google access
// tokens and never lets one reach the agent machine (C327).
// Each call returns fresh slices.
func GCP() Preset {
	api := []string{gcpVertex, gcpVertexLocation, gcpVertexUS, gcpVertexEU, gcpSpeech, gcpSpeechUS, gcpSpeechEU, gcpSpeechLocation, gcpStorage, gcpIAM, gcpResourceManager}
	allow := make([]allowlist.Rule, 0, len(api)+1)
	inject := make([]store.Injection, 0, len(api)+1)
	for _, h := range api {
		allow = append(allow, rule(h, anyMethod, "/**"))
		inject = append(inject, store.Injection{Host: h, Scheme: store.SchemeGoogleOAuth})
	}
	// google-auth refreshes the placeholder ADC file here (§2.3).
	allow = append(allow, rule(gcp.TokenHost, post, "/token"))
	inject = append(inject, store.Injection{Host: gcp.TokenHost, Scheme: store.SchemeGoogleOAuth})
	return Preset{
		Name:   "gcp",
		Title:  "Google Cloud",
		Allow:  allow,
		Deny:   []allowlist.Rule{},
		Inject: inject,
		// gcloud sends CLOUDSDK_AUTH_ACCESS_TOKEN as its bearer token
		// (googlecloudsdk/core/credentials/store.py); scro setup gcloud reads
		// GOOGLE_OAUTH_ACCESS_TOKEN and writes the placeholder ADC file and
		// gcloud's access token file from it (§2.4, §5.3).
		Env:  []string{"CLOUDSDK_AUTH_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN"},
		Gate: gcp.Gate,
		// gcloud ignores SSL_CERT_FILE and REQUESTS_CA_BUNDLE for its own
		// calls; it reads core/custom_ca_certs_file (inference, §10).
		Setup:      []string{`export CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE="$SSL_CERT_FILE"`},
		SecretPage: "https://console.cloud.google.com/iam-admin/serviceaccounts",
		HostParams: map[string]string{LocationParam: gcp.LocationPattern},
	}
}
