- C-sentence-approval-form [ui] An approval is one sentence whose words are the choices: who, what, where, for how long; every way to say no is a second screen, and a yes for a while always leaves out changes to CI, build and dependency files — so a person reads exactly what one tap allows, on one phone screen.

Supersedes C-pattern-a-approval-ui. Partly supersedes C227 (the layout of the choice), C190 (the person may no longer let sensitive paths through in a grant), C258 (the folds), C282 (how a deny asks once more) and C503 (the buttons' colors).

- The approval page's sentence is "Let `<machine>` … just once". Each gate writes its words as parts (`gate/packages/core/src/sentence.ts`); a part that names an axis is a word the person can change, and its native `<select>` lists the words of the other widths and "From now on" reaches. A gate that writes no sentence gets one from its title and each grant's reach, so a new service needs no page code.
- "just once" is picked on every open, but for the openings of C351 and C-approval-page-return. A wider reach picked while it says "just once" also picks a time. The count is a word too (C-choosable-grant-count).
- Under the sentence, each thing shows only while it applies to the pick: warnings with an icon, one line for what still asks, facts, then the request's details in a fold. A warning is never folded.
- Deny opens its own screen, "Don't let … this time". Its picker holds the other ways to say no: until an hour from now, block the machine, lock the vault. The last two open the vault page, where they happen (C-machine-block). Cancel stands where Deny stood, so a double tap denies nothing (C282).
- "Review and approve all N" shows above the buttons while the sentence is as it opened (C487).
- `…AndSensitive` grant widths are no longer offered, for merges and for pushes. A choice stored with one before the update reads as the same width without it, a hand-off already open on the vault page may still finish as shown, and a grant signed with one works until it ends.
- "From now on" is not offered for a request that itself changes a sensitive path.
- "From now on" starts at this machine only, where the rule can name one machine (C-stop-asking-machine-reach).
- The vault page writes its own sentence from the signed values: a pull request merge, an auto-merge, a push and an API route call in words of their own, any other request from its signed view's title. A grant's sentence uses the grant's scope or the gate's whole line for it. It names each pull request that changes CI, build or dependency files from the signed facts, and links the signed pull request on GitHub.
- A sentence never says less than the approval covers. A group's sentence names a target only when every request in it has the same one, a target in another AWS account names that account, and a free name of more than one word, such as a file's or a label's, stands in quotation marks.
- Back never lands on a decided approval: the tab marks it finished, and the page steps back past it (`gate/apps/web/src/lib/finished-approval.ts`).
- A remembered pick is offered again below the sentence and never picked by itself (C-remembered-picks).
- The duration rule holds on both pages: the cap shows before a time is typed, 90m, 2h30m and 18:40 all read, and a time over the cap keeps the pick.

Tests: `gate/apps/web/src/lib/approval-form.test.ts`, `gate/apps/web/src/lib/vault-sentence.test.ts`, `gate/apps/web/src/components/approval-components.test.tsx`, `gate/apps/web/browser/phone.browser.ts`, `proxy/e2e/browser/browser.mjs`.
