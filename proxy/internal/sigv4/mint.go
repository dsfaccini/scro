package sigv4

import (
	"bytes"
	"slices"
)

// The mint guard's floor at botocore 1.45.8, the gate's pin
// (docs/design/aws-proxy.md §8): the output secret members of the locked rows
// that return a new credential on the IAM, STS and SSM hosts, from the gate's
// reviewed list. SSM's TokenValue is not one, since ssm.session is deny, not
// locked (C31). The gate's model script writes both lists to
// docs/testdata/aws_floor.json, and TestMintGuardFile pins them to that file.
var (
	// MintGuardServiceModels are the service models whose answers the mint
	// guard checks, sorted.
	MintGuardServiceModels = []string{"iam", "ssm", "sts"}
	// MintMarkers are the member names that mark a new credential, sorted.
	MintMarkers = []string{
		"ActivationCode",
		"Base32StringSeed",
		"Certificate",
		"ContextAssertion",
		"QRCodePNG",
		"SecretAccessKey",
		"ServiceCredentialSecret",
		"ServicePassword",
		"SessionToken",
		"WebIdentityToken",
	}
)

// MintGuarded reports whether the mint guard checks the answers of r's host.
func (r Row) MintGuarded() bool {
	return slices.Contains(MintGuardServiceModels, r.ServiceModel)
}

// MintMarker returns the first marker body carries, whatever its content
// type, or "" for none: as the JSON key "Name", the quoted name, which a JSON
// string holds only escaped, or as an XML start tag, "<Name" followed by '>',
// '/' or whitespace. Quoted text in XML also matches, which fails closed.
func MintMarker(body []byte) string {
	for _, m := range MintMarkers {
		if bytes.Contains(body, []byte(`"`+m+`"`)) || xmlStartTag(body, m) {
			return m
		}
	}
	return ""
}

// xmlStartTag reports whether body holds a start tag or an empty-element tag
// named name.
func xmlStartTag(body []byte, name string) bool {
	open := []byte("<" + name)
	for i := bytes.Index(body, open); i >= 0; {
		rest := body[i+len(open):]
		if len(rest) > 0 && bytes.IndexByte([]byte(">/ \t\r\n"), rest[0]) >= 0 {
			return true
		}
		j := bytes.Index(rest, open)
		if j < 0 {
			return false
		}
		i += len(open) + j
	}
	return false
}
