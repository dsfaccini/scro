package azure

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// credentialMembers are the JSON members, in lowercase, under which Resource
// Manager returns a live credential.
var credentialMembers = map[string]bool{
	"accesskey": true, "accesssas": true, "accountkey": true,
	"adminpassword": true, "administratorloginpassword": true, "apikey": true,
	"authorizationkey": true, "certificatepassword": true, "clientsecret": true,
	"password": true, "primaryaccesskey": true, "primaryconnectionstring": true,
	"primarykey": true, "primarymasterkey": true, "primaryreadonlymasterkey": true,
	"primarysharedkey": true, "privatekey": true, "publishingpassword": true,
	"sastoken": true, "secondaryaccesskey": true, "secondaryconnectionstring": true,
	"secondarykey": true, "secondarymasterkey": true, "secondaryreadonlymasterkey": true,
	"secondarysharedkey": true, "sharedaccesskey": true, "sharedkey": true,
	"storageaccountkey": true,
}

// valueMembers hold the value of a template parameter or output, whose own
// name is the member around them.
var valueMembers = map[string]bool{"value": true, "defaultvalue": true}

// connectionSecret is the part of a connection string that is a credential.
// One without it, such as Application Insights', only names an endpoint.
var connectionSecret = regexp.MustCompile(`(?i)(accountkey|sharedaccesskey|sharedaccesssignature|password|pwd|sig)=[^;]`)

// readPost are the POST operations on ARMHost that only read, by their last
// segment, as the gate lists them (docs/testdata/azure_read_posts.json). Every
// other POST answers with what the person approved, such as a key.
var readPost = regexp.MustCompile(`(?i)/(calculateexchange|calculateprice|calculatetemplatehash|checkaccess|checknameavailability|checkpolicyrestrictions|checkresourcename|checkzonepeers|connectivitycheck|exporttemplate|forecast|getentities|instanceview|ipflowverify|nexthop|query|queryresults|resourceshistory|securitygroupview|summarize|topology|validate|validatemoveresources|whatif)$|/providers/microsoft\.resourcegraph/resources$`)

// signedURL is a URL that carries its own shared access signature.
var signedURL = regexp.MustCompile(`(?i)[?&;]sig=[^&;]`)

// credentialGet are the GETs the gate asks the person for as credential reads,
// so their answer is what the person approved.
var credentialGet = regexp.MustCompile(`(?i)/providers/(microsoft\.documentdb/databaseaccounts/[^/]+/readonlykeys|microsoft\.network/connections/[^/]+/sharedkey|microsoft\.web/sourcecontrols/[^/]+)$`)

// MintGuarded reports whether the mint guard checks the answer of a request
// with method for path on r's host: a read on Resource Manager. path is the
// decoded path without the query, as the gate reads it.
func (r Row) MintGuarded(method, path string) bool {
	if r.Audience != AudienceARM {
		return false
	}
	// The gate reads one trailing slash away.
	path = strings.TrimSuffix(path, "/")
	return method == http.MethodGet && !credentialGet.MatchString(path) || method == http.MethodPost && readPost.MatchString(path)
}

// MintMember returns the first member of body, the answer to a read, that
// holds a live credential, or "" for none. In a body that is not JSON, a
// member's quoted name anywhere counts, which fails closed.
func MintMember(body []byte) string {
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return ""
	}
	m, err := credentialMember(body)
	if err == nil {
		return m
	}
	lower := bytes.ToLower(body)
	for _, name := range slices.Sorted(maps.Keys(credentialMembers)) {
		if bytes.Contains(lower, []byte(`"`+name+`"`)) {
			return name
		}
	}
	return ""
}

// frame is one open JSON object or array.
type frame struct {
	array bool
	// name is the member that holds the frame, inherited through arrays.
	name string
	// key is the member whose value comes next, in an object.
	key    string
	hasKey bool
}

// credentialMember walks body token by token, so a repeated member is read
// each time it appears.
func credentialMember(body []byte) (string, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var stack []frame
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) && len(stack) == 0 {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		var top *frame
		if len(stack) > 0 {
			top = &stack[len(stack)-1]
		}
		if delim, ok := tok.(json.Delim); ok && (delim == '}' || delim == ']') {
			stack = stack[:len(stack)-1]
			continue
		}
		if top != nil && !top.array && !top.hasKey {
			if k, ok := tok.(string); ok {
				top.key, top.hasKey = k, true
			}
			continue
		}
		// tok is a value, or opens one: name is the member that holds it.
		name, around := "", ""
		if top != nil {
			name, around = top.name, ""
			if !top.array {
				name, around = top.key, top.name
				top.hasKey = false
			}
		}
		switch v := tok.(type) {
		case json.Delim:
			stack = append(stack, frame{array: v == '[', name: name})
		case string:
			if m := liveCredential(name, around, v); m != "" {
				return m, nil
			}
		}
	}
}

// liveCredential returns the credential member that value stands under: name,
// or around when name is a template's value member.
func liveCredential(name, around, value string) string {
	if valueMembers[strings.ToLower(name)] {
		name = around
	}
	l := strings.ToLower(name)
	switch {
	// A template expression names a parameter and holds no value ("[[" opens a
	// literal); asterisks are Azure's mask.
	case value == "", strings.Trim(value, "*") == "",
		strings.HasPrefix(value, "[") && !strings.HasPrefix(value, "[[") && strings.HasSuffix(value, "]"):
		return ""
	case credentialMembers[l], l == "connectionstring" && connectionSecret.MatchString(value):
		return name
	case name != "" && signedURL.MatchString(value):
		return name
	}
	return ""
}
