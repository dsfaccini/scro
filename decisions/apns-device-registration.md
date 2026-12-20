- C-apns-device-registration [app] Only an APNs device's live owning session can renew its relay token, keeping its mutes. A fresh pairing uses a new device key and clear mutes. This keeps delivery under the registering session's control. The gate process always sends `level` `active` (Time Sensitive is kept outside iOS 1.0); the push relay emits the generic original alert at `active`.

Another session gets `409` when it presents a registered public device
key, even if the same passkey signed it in. Signed registration migration
and recovery are tracked in issue #85.
The [push relay protocol](../docs/design/push-relay.md) specifies the gate
routes, the HPKE-sealed notice and the relay response handling.
