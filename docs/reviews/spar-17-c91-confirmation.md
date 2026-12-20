# spar-17: re-probe of the spar-16 fixes (C91)

Reviewed at `e28583d`. spar-16 is `docs/reviews/spar-16-c90-confirmation.md`.

"Verified" means run in a scratch extract of `e28583d` (`git archive`, then `bun install --frozen-lockfile`), or read in the code, this session. "Inference" marks claims not checked. No request reached AWS. The probes are not committed. They sit in `<scratchpad>/cram17/gate/`:

- `packages/core/src/aws/spar17.probe.test.ts`;
- `packages/core/src/aws/spar16.probe.test.ts` and `apps/web/src/server/aws/spar16.probe.test.ts`, spar-16's probes copied over unchanged.

In that extract the core AWS suites and the web `aws`, `authorize`, `vault`, `approvals`, `policy` and `components` suites pass. Only four spar-16 probes fail, and each fails on the assertion that stated its gap.

## 1. spar-16's points

| spar-16 | Status | Verified by |
| --- | --- | --- |
| §3 full-ARN secret name | closed for calls, see §2 | Under `allow *`, a `deny` or `ask` on `prod/db` now catches the full ARN by `SecretId`, after `/aws/reference/secretsmanager/`, and inside a parameter ARN. A `resource` deny on the partial ARN catches it, and so does one on the partial ARN plus `*`. The same holds for `secret.write` by `PutSecretValue`, and for the full-ARN entry of a `SecretIdList`. An exact `allow` on `prod/db` makes the full ARN `ask`. A grant from a read by name does not cover a read by full ARN. `prod/db-backup` by name keeps its name. By ARN it is read as possibly suffixed, so a deny on `prod/db` catches it: fail closed, as designed. |
| §2.1 secret ARN with no name | closed | `…:secret` and `…:secret:` are `bad-arn` as `SecretId`, and refused after the reference prefix. |
| §2.2 reference version with `:` | closed | `/aws/reference/secretsmanager/a:b:c` and `…/{full ARN}:a:b` are `bad-secret-reference`. `/app/db:1` keeps its selector. |
| suffix warning | present, see §3 | `secretSuffixWarning` fires on a `deny` or `ask` whose secret condition or secret resource ARN ends in `-` and six characters. It also fires on a rule whose action is `*`. It does not fire on `allow`, on the bare name, or on a suffixed prefix (`prod/db-AbCdEf*`). |

## 2. The effective diff and the second reading

**This hides a loosening, and an agent can propose it.** Both points verified by probe.

- **Before:**
  - `allow secret.read secret: prod/db-*`;
  - `deny secret.read secret: prod/db`.
- **After:** the deny is removed.
- **Real effect:** `GetSecretValue` of the full ARN `…:secret:prod/db-AbCdEf` goes **deny → allow**. Before, the exact deny caught the bare reading and outranked the prefix allow; after, the prefix allow matches as written. By name, `prod/db` goes deny → ask.
- **What `diffAwsModes` reports:** three cells, `prod/db`, `(unknown)` and `* (every name)`, each **deny → ask**. No cell says `allow`.
- **What `awsAgentProposalIssue` returns:** `undefined`, though `secret.read` is high-impact. Its check is "becomes `allow` in some cell", and no sampled cell does.

So an agent can propose a change that makes full-ARN reads of a denied secret `allow`. The person then signs a review that says `ask`.

**Cause (read in `policy-diff.ts`):** `sampleFacts` builds facts with no `secretWithoutSuffix`. So no sample has the second reading, and a rule that matches only through it never decides a sample.

**Fix:** add second-reading samples to the `secret` and `resource` dimensions.

- **Which patterns need one.** Only an exact pattern is affected. A prefix pattern already matches the suffixed name as written. So, for each exact `secret` pattern `P` the action's rules name, add a sample:
  - its name is `P-` and six characters, so it is read from a full ARN;
  - its `secretWithoutSuffix` is `{ name: P }`.
- **Choosing the six characters.** Choose them as `distinguishing` does: one sample inside each prefix pattern that starts with `P-`, and one outside all of them.
- **Resource ARNs.** Do the same for each exact secret ARN in `resource`.

With these samples, the case above reports `prod/db (by full ARN): deny → allow`, and the agent proposal is refused as `HighImpact`.

**Not affected:** adding `allow prod/db-*` beside `deny prod/db` already shows `prod/db-*: ask → allow`, and an agent proposal of it is refused.

## 3. Where the warning shows

**Verified (read and probe):** the warning shows only on the policy page's **Viewing** step, beside rules already in force (`AwsPolicyPanel`, `awsRuleLoopholes`).

The **Reviewing** step and the vault page's ceremony both read their loopholes from `awsPolicyChange`. That function adds a loophole only to a loosening that makes an action `allow`. In the probe, adding `deny secret prod/db-AbCdEf` to a policy that allows `*` gives `loopholes: []`. So the person first sees the warning after they have signed.

This is not a widening, so leaving it out of the ceremony is defensible. But the warning arrives too late to change what was signed.

**Fix:** give `awsPolicyChange` a context line for each added `deny` or `ask` rule that `secretSuffixWarning` flags. The review and the ceremony then both show it, and the ceremony's existing `loopholeContext` bound applies.

## 4. A choice to confirm, not a gap

**An exact `allow` on the suffixed name beats an exact `deny` on the bare name.**

- **Verified by probe:** with `allow secret prod/db-AbCdEf` beside `deny secret prod/db`, the full ARN is **allowed**. With `allow prod/db-*` in place of the exact allow, it is denied: the exact deny outranks the prefix.
- **Why:** `matchFacts` widens which rules match, but the evaluator still ranks rules by their own patterns, not by which reading they matched.
- **I'd keep it.** The allow names exactly what the call names. Adding such an allow shows as `ask → allow` in the diff, and an agent cannot propose it.
- **If "doubt fails closed" should win here:** a `deny` or `ask` that matches only through the bare reading would outrank every `allow` that matches only as written.

## Scope

- **Covered:** the C91 diff in `gate/` (`policy.ts`, `targets.ts`, `classify/index.ts`, `AwsPolicyPanel.tsx`), plus `policy-diff.ts` as far as the second reading goes.
- **Left out:**
  - the design doc, `DECISIONS.md` and `GLOSSARY.md` edits;
  - whether the AWS proposal page shows the suffix warning on an agent's proposed rule;
  - `DescribeSecret` and the other Secrets Manager operations beyond the three I probed.
