package azure

import (
	"encoding/json"
	"os"
	"testing"
)

// A POST the gate reads must be mint guarded, or a credential in its answer
// reaches the machine on a read.
func TestMintGuardedCoversGateReadPosts(t *testing.T) {
	data, err := os.ReadFile("../../docs/testdata/azure_read_posts.json")
	if err != nil {
		t.Fatal(err)
	}
	var posts []string
	if err := json.Unmarshal(data, &posts); err != nil || len(posts) == 0 {
		t.Fatalf("no read posts: %v", err)
	}
	arm := Row{Audience: AudienceARM}
	for _, post := range posts {
		if path := "/subscriptions/x/providers/" + post; !arm.MintGuarded("POST", path) {
			t.Errorf("POST %s is not mint guarded", path)
		}
	}
}
