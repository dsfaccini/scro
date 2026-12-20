- C-tap-covers-shown-request [approvals] A tap approves only the request its page showed. A retry of that request joins the approval and costs no tap; once another request joins it, the tap is refused and the page asks for a new one. — What goes through is what the person read and signed.

- Begin keeps the approval's fingerprint in the ceremony beside the intent
  text. Finish refuses with `409 intent_changed` when the approval's
  fingerprint is another one, for a tap of its own and for a group
  (`proxy/docs/vault-relay.md` §3).
- Of the calls held on one approval, only the one with its fingerprint goes
  through by it.
- On `intent_changed` the vault page begins the ceremony again and says above
  it that the agent changed the request (`docs/design/ui-states.md` §4.3).
- An approval or group ceremony that an earlier version began, such as one
  open during an upgrade, holds no fingerprint, so it is gone and the person
  starts again.
