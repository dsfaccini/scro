//go:build scrodemo

package vault

// SealAppVaultKeyForReviewDemo seals the vault key to a scro app passkey's
// unwrap key for its credential id: enc ‖ ciphertext, 113 bytes, the format
// the vault page's sealAppVaultKey writes at app pairing (docs/formats.md,
// "Vault crypto"). Only the review demo's build has it, for
// SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS (docs/design/native-app.md §8.3): whoever
// holds the unwrap key's private half opens the vault key. It returns
// ErrLocked unless a window is open.
func (v *Vault) SealAppVaultKeyForReviewDemo(unwrapKey, credentialID []byte) ([]byte, error) {
	v.mu.Lock()
	expired := v.expireDueLocked()
	defer v.notify(expired)
	defer v.mu.Unlock()
	if v.state != Unlocked {
		return nil, ErrLocked
	}
	// An app's unwrap key is a P-256 point, never the post-quantum seal key's size.
	if len(unwrapKey) != SealedEncSize {
		return nil, ErrSealed
	}
	enc, ciphertext, err := SealToKey(unwrapKey, AppVaultKeyInfo(credentialID), v.key)
	if err != nil {
		return nil, err
	}
	return append(enc, ciphertext...), nil
}
