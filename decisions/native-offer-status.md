- C-native-offer-status [vault] Bind native passkey offer status to a key committed in the offered passkey's possession assertion — an app can recover its own delayed admission across restarts while the vault protects other pending changes.

Advertise scoped support in restricted status. Bind the offer and credential
to the commitment when possession verifies. The binding moves atomically
with admission or the pending security change. Keep terminal receipts under
the state MAC for 24 hours. Offer polling is read-only and cold state needs
verification. See `proxy/docs/formats.md`, "Native offer status".
