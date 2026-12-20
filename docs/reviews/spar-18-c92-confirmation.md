# spar-18: re-probe of the spar-17 fixes (C92)

Reviewed at `2916fad`. spar-17 is `docs/reviews/spar-17-c91-confirmation.md`.

"Verified" means run in a scratch extract (`git archive`, then `bun install --frozen-lockfile`), or read in the code, this session. "Inference" marks claims not checked. No request reached AWS. The probes are not committed. They sit in `<scratchpad>/cram18/gate/`:

- `packages/core/src/aws/spar18.probe.test.ts`, which holds the fuzz below and the rule-warning checks;
- the spar-16 and spar-17 probes, copied over unchanged.

In the `2916fad` extract the core AWS suites and the web `server` and `components` suites pass. Only the old probes fail, and each fails on the assertion that stated its gap.

## 1. The effective diff

**Closed.**

- **The spar-17 §2 case (verified by probe).** Removing `deny prod/db` beside `allow prod/db-*` now shows the cell `prod/db (by full ARN matching prod/db-*): deny → allow`. `awsAgentProposalIssue` refuses the change as `HighImpact`.

### The fuzz probe

**How it works.** The probe draws a random policy, changes it once (removes a rule, adds one, or changes a mode), and evaluates concrete calls before and after. It reports a miss when a call loosens and:
- the diff shows no loosening for its action; or
- the call becomes `allow` and the diff shows no cell becoming `allow`; or
- the call becomes `allow` on a high-impact action and `awsAgentProposalIssue` lets an agent propose the change.

**Secrets.**
- **Rules:** `secret.read` rules with secret conditions, secret resource ARNs, or both.
  - Exact patterns: `prod/db`, `prod/db-AbCdEf`, `prod/db-backup`.
  - Prefix patterns: `prod/db-*`, `prod/db-A*`, `prod/db-Ab*`, `prod/*`, `*`.
  - The matching ARN forms of each.
- **Calls:** real `GetSecretValue` calls, by name and by full ARN, for ten names. Among them are `prod/db-backup-Xy12Ab`, `prod/db-AbCdEf-Zz9988` and `prod/db-abcdef`.

**IAM.**
- **Rules:** `iam.principal_write` rules with role resource ARNs that differ in case: `a*`, `A*`, `A~`, `ab`, `AB`, `a`, `*`.
- **Calls:** facts for roles `a`, `ab`, `A~`, `AB`, `a~`, `Ab`, `b`.

**Verified by probe:**

| Extract | Secret misses | IAM misses |
| --- | --- | --- |
| `27a5423` (before C92), 2,500 policy pairs each | 4 | 52 |
| `2916fad` (C92), 2,500 pairs | 0 | 0 |
| `2916fad`, three more seeds of 4,000 pairs each | 0 | 0 |

- **The misses before C92 are real.** One example is the PM's IAM case: `allow role/a*` added beside `ask role/A~` and `deny role/a`. Role `ab` goes ask → allow, and the diff showed nothing. Another: removing `ask` on the partial secret ARN beside `allow …:secret:prod/db-*`. The full-ARN read of `prod/db-backup` goes ask → allow, and the diff showed nothing.
- **When samples run out, it fails closed (read in the code).** If `suffixCells` cannot pick a sample, it returns `undefined`. The diff is then `tooLargeToCompare`, which counts as loosening.
- **The extra sample for an exact full name works (probe).** Take spar-17's "kept" case: an exact allow on `prod/db-AbCdEf` beside an exact deny on `prod/db`. Removing the deny now also reports `prod/db (by full ARN): deny → ask`. That line is right: a full ARN of `prod/db` with any other suffix loosens.
  - The full ARN `prod/db-AbCdEf` was already allowed, so the diff shows no line for it.
  - The fuzz covers the cell for that exact full name: its call lists include `prod/db-AbCdEf` by ARN.

## 2. Where the warning shows

**Closed.**

- **Verified by probe:** `awsPolicyChange(...).ruleWarnings` holds one entry when a suffixed `deny` is added, and one when its mode changes to `ask`. It holds none when the rule is unchanged, and none for an `allow`.
- **Verified by the repo test** (`two-gates.test.ts`): the review endpoint returns the warning, and `policy.begin` puts it in the ceremony as the unsigned context line "Loophole warning: deny secret.read", tone `warning`.
- **Read:** the Reviewing step (`AwsPolicyPanel`) and `GateProposalView` both pass `gateRuleWarnings(review)` to `ReviewAndSign`.

**One small gap (read in the code).** In `vault/policy.ts`, `ruleWarningContext` gets the room left after the loophole lines. When loopholes fill the 32 context lines, the rule warnings are dropped with no count line. A count line would say "N more rules have a loophole warning". The review on the policy page still shows them. They widen nothing, so this is cosmetic.

## Scope

- **Covered:** the C92 diff in `policy-diff.ts`, `policy.ts`, `render-model.ts`, `vault/policy.ts`, `policy/sign.ts`, `aws/pages.ts` and the web components that show `ruleWarnings`.
- **Left out:**
  - **Other dimensions in the fuzz:** it varied only secret names, secret resource ARNs and IAM role ARNs. Account, region, agent and the other condition keys were not varied.
  - **Other operations:** it ran no action beyond `secret.read` and `iam.principal_write`.
  - **Rendering:** the browser rendering of the new warnings.
  - **`render-model.json`:** its regeneration is with another subagent.
  - **The design doc and `agent_docs/web.md`:** their edits.
