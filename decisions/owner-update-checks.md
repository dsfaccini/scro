- C-owner-update-checks [gate] Only a session of the vault's owner turns update checks on or off, runs one, or dismisses an update notice; every session can read the update state. — The state is shared by the whole vault, so one teammate must not hide an update from everyone.

- `POST /api/update/settings`, `/api/update/check` and `/api/update/dismiss` answer any other principal `403` before they touch `update_check_state`.
- Settings and the Update page lock the controls until the session's principal is known, and leave out the buttons for anyone but the owner.
