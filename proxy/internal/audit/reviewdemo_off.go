//go:build !scrodemo

package audit

// reviewDemoVerifier is empty: this build reads no review demo record.
type reviewDemoVerifier struct{}

// reviewDemoRecord handles no record: only a build with the scrodemo tag
// writes or accepts the review demo's records (docs/design/native-app.md
// §8.3), so this build's audit verify refuses a log that holds one.
func (v *verifier) reviewDemoRecord(record) (bool, error) { return false, nil }
