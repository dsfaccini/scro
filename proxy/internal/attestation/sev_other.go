//go:build !linux

package attestation

type unsupportedReporter struct{}

// DefaultReporter returns a stub reporter on platforms without /dev/sev-guest.
func DefaultReporter() Reporter { return unsupportedReporter{} }

func (unsupportedReporter) GetExtReport([UserDataSize]byte) (RawEvidence, error) {
	return RawEvidence{}, ErrUnavailable
}
