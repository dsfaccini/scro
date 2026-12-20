- C-storekit-chain-time [app] Verify a StoreKit proof's certificate chain offline at the transaction's signedDate and check expiresDate against the relay's clock — an unexpired subscription proof can outlive its signing certificate.

The signature binds `signedDate`. The push relay allows up to five minutes
of clock skew and verifies the leaf and intermediate against its embedded
Apple Root CA - G3. See [the protocol](../docs/design/push-relay.md#2-post-v1register-app-to-relay)
and [Apple's signedDate documentation](https://developer.apple.com/documentation/storekit/transaction/signeddate).
