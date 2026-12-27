- C-brand-loaders [ui] A wait with a line of its own in the gate app and on the vault page shows its words with the brackets mark in motion, one of three motions picked at random; the finish plays only on the vault's confirmed answer — so a wait looks alive and like scro, and motion never claims a success that is not there.

- One pick per wait: a redraw keeps it, and the finish belongs to the loader
  that waited. In the gate app the browser picks after the first paint, since
  the server cannot know the pick.
- The words stay and carry the meaning. The drawing is hidden from a screen
  reader.
- It fades in after 250 ms, in a box reserved from the first paint.
- No loader while the person must act (the device's passkey prompt), in a
  header, or in a button, which keeps its words (`docs/design/ui-states.md`).
- A wait told inside a longer sentence, a table cell or a button stays words.
- The finish plays once. A batch store's done view is a list with no line for
  its outcome, so it has no finish.
- Reduced motion: a slow pulse of opacity, no movement, no finish.
- The vault's floating "Working…" has none: it also shows during the passkey
  prompt. It hides while the line under the passkey button shows a loader.
