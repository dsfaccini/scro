package slack

import (
	"net/url"
	"testing"
)

func TestRefusalBody(t *testing.T) {
	const want = `{"ok":false,"error":"scro_denied","response_metadata":{"messages":["[ERROR] scro: no <x> & y"]}}`
	for host, status := range map[string]int{APIHost: 200, FilesHost: 503} {
		if got, body := RefusalBody(host, 503, "scro: no <x> & y"); got != status || string(body) != want {
			t.Errorf("%s: %d %s, want %d %s", host, got, body, status, want)
		}
	}
}

func TestCheckToken(t *testing.T) {
	for _, c := range []struct {
		placeholder, secret string
		want                error
	}{
		{"xoxb-scro-slack-k3n9x2ab", "xoxb-1-2-abc", nil},
		{"xoxp-scro-slack-user-k3n9x2ab", "xoxp-1-2-abc", nil},
		{"xoxb-scro-slack-k3n9x2ab", "xoxp-1-2-abc", ErrBot},
		{"xoxp-scro-slack-user-k3n9x2ab", "xoxb-1-2-abc", ErrUser},
		{"xoxb-scro-slack-k3n9x2ab", "xapp-1-A1-2-abc", ErrBot},
		{"xoxb-scro-slack-k3n9x2ab", "xoxe.xoxb-1-abc", ErrRotating},
		{"xoxp-scro-slack-user-k3n9x2ab", "xoxe-1-abc", ErrRotating},
		{"xoxb-scro-slack-k3n9x2ab", "xoxb-1 2", ErrSpace},
		{"xoxb-scro-slack-k3n9x2ab", "xoxb-scro-slack-k3n9x2ab", ErrPlaceholder},
		{"scro-mine", "xoxb-1-2-abc", nil},
		{"", "xoxp-1-2-abc", nil},
		{"", "xoxc-1-2-abc", ErrToken},
	} {
		if err := CheckToken([]byte(c.secret), KindOfPlaceholder(c.placeholder)); err != c.want {
			t.Errorf("CheckToken(%s) under %q = %v, want %v", c.secret, c.placeholder, err, c.want)
		}
	}
}

func TestIsLookup(t *testing.T) {
	const api = "https://slack.com/api/"
	for raw, want := range map[string]bool{
		api + "auth.test": true,
		api + "team.info": true,
		api + "conversations.info?channel=C0EXAMPLE1&include_num_members=true": true,
		api + "conversations.info?channel=D0EXAMPLE1&include_num_members=true": true,
		api + "conversations.info?channel=G0EXAMPLE1&include_num_members=true": true,
		api + "users.info?user=U0EXAMPLE1":                                     true,
		api + "users.info?user=W0EXAMPLE1":                                     true,
		api + "files.info?file=F0EXAMPLE1":                                     true,

		api + "auth.test?":                            false,
		api + "auth.test?token=x":                     false,
		api + "team.info?team=T0EX":                   false,
		api + "auth.tes%74":                           false,
		api + "auth.test/":                            false,
		api + "Auth.test":                             false,
		api + "conversations.info":                    false,
		api + "chat.postMessage":                      false,
		api + "conversations.list":                    false,
		api + "files.info?file=F0EX":                  false,
		api + "conversations.info?channel=C0EXAMPLE1": false,
		api + "conversations.info?include_num_members=true&channel=C0EXAMPLE1":         false,
		api + "conversations.info?channel=C0EXAMPLE1&include_num_members=true&token=x": false,
		api + "conversations.info?channel=U0EXAMPLE1&include_num_members=true":         false,
		api + "conversations.info?channel=C0example1&include_num_members=true":         false,
		api + "users.info?user=U0EXAMPLE1&token=x":                                     false,
		api + "users.info?user=U0EXAMPLE1%0A":                                          false,

		"https://www.slack.com/api/auth.test":   false,
		"https://files.slack.com/api/auth.test": false,
		"https://slack.com:8443/api/auth.test":  false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := IsLookup(u); got != want {
			t.Errorf("IsLookup(%s) = %v, want %v", raw, got, want)
		}
	}
}
