# spar-16: re-probe of the spar-15 fixes (C90), and the full-ARN secret name

Reviewed at `origin/main` `8d55718`. spar-15 is `docs/reviews/spar-15-c88-confirmation.md`.

"Verified" means run in a scratch extract of `8d55718` (`git archive`, then `bun install --frozen-lockfile`), or read in the code, this session. "Inference" marks claims not checked. No request reached AWS. The probes are not committed. They sit in `<scratchpad>/cram16/gate/`:

- `packages/core/src/aws/spar16.probe.test.ts`;
- `apps/web/src/server/aws/spar16.probe.test.ts`;
- spar-15's three probes, copied over unchanged.

In that extract the core AWS suites and the web `aws`, `authorize`, `vault` and `approvals` suites pass, with every probe.

## 1. spar-15's three points

| spar-15 | Status | Verified by |
| --- | --- | --- |
| §2.1 secret reference by ARN | closed, see §3 | `/aws/reference/secretsmanager/{full ARN}` gives secret `prod/db-AbCdEf`, in the ARN's account and region, denied under `deny prod/*`. With `:AWSPREVIOUS` it carries `parameterVersion`. Inside a parameter ARN it reads the same. An empty id, a capitalised `ARN:` and another service's ARN are refused (`bad-secret-reference`, `arn-service`). |
| §2.2 deny wording | closed | The moved key pair's deny names both accounts: "cram read the key pair of aws-main in account 999999999999, but the policy maps aws-main to account 123456789012", with both remedies. A failed check says "has not confirmed … failed or has not run". No mapping says "maps aws-main to no account". No approval opens in any of the three. Naming the account tells the agent nothing it cannot read itself: `sts GetCallerIdentity` is `allow` under the default policy. |
| §2.3 in-flight registration | closed | Read: `mapped` registers the check and arms its `onExit` in one `uninterruptibleMask`, restoring only the check. A waiter's await is bounded by the check's deadline, and a waiter that times out clears the entry, so the next call checks again. The repo's new `account-checks.test.ts` cases (an interrupted runner; a fetch that ignores interruption) pass, as does spar-15's `spar15b`. |

## 2. Two small gaps in the reference fix

1. **A secret ARN with no name reads as the secret `""`.**
   - **Verified by probe:** `arn:aws:secretsmanager:us-east-1:123456789012:secret` and the same ARN ending in `:` give secret target `""`. That happens both after `/aws/reference/secretsmanager/` and as `SecretId`. Both are allowed under `allow *` plus `deny prod/*`. `referencedSecret` refuses an empty id, but it never sees this one: `toTarget` parses the ARN first, and `nameFromArn` returns the empty name.
   - **Inference:** AWS rejects the call, because no secret has an empty name. So nothing is read; the target is simply wrong.
   - **Fix:** `nameFromArn` refuses an empty secret name (`bad-arn`).
2. **`/aws/reference/secretsmanager/a:b:c` is not refused**, though C90's commit message and the `referencedSecret` doc say a `:` outside a secret ARN is.
   - **Verified by probe:** `splitParameterVersion` splits first, so the target is secret `a` with `parameterVersion` `b:c`.
   - Not a widening: a secret name holds no `:`, so every reading names secret `a`.
   - **Fix:** either correct the doc, or refuse a `parameterVersion` that holds a `:`.

## 3. The full-ARN secret name

**Confirmed. It predates C90, and C90 now gives the SSM reference path the same gap.**

**Verified by probe**, under `allow secret.read secret: *` and `deny secret.read secret: prod/db`:

- `GetSecretValue` with `SecretId` `prod/db`: denied.
- With the partial ARN `…:secret:prod/db`: denied.
- With the full ARN `…:secret:prod/db-AbCdEf`: target `prod/db-AbCdEf`, **allowed**. Adding a `VersionStage` changes nothing.
- `GetParameter` of `/aws/reference/secretsmanager/{full ARN}`: **allowed**.
- An `ask` on `prod/db` in place of the deny: the full ARN is **allowed**.
- A deny on `prod/db*` catches the full ARN; a deny on `*/db` misses it. Any pattern that ends with the name misses.
- **The same gap by resource:** `deny resource: …:secret:prod/db` catches the call by name and by partial ARN. It misses the full ARN.
- The classifier leaves a name read by name as given: `prod/db-backup` stays `prod/db-backup`.

**Proposed rule. I agree with the asymmetric one**, as `resourceMatches` (spar-13 §1.4) does for IAM names.

1. **Where it applies.** A secret target the classifier read from an ARN (the target carries `arn`), whose name ends in `-` and six characters, has two readings: `N-XXXXXX` as written, and `N`.
2. **`deny` and `ask` match either reading.** For the `secret` condition, test both names. For `resource`, test both the ARN as written and the ARN without the suffix.
3. **`allow` matches only the name as written.** Grants, which work like allows, stay exact as well.
4. **Only targets read from an ARN.** By name, `prod/db-backup` is its own secret. Applying the rule to names would make a deny on `prod/db` catch it.
5. **Any six characters after the last `-`, not only alphanumerics.** Matching too much only ever tightens a deny or an ask.
   - **Inference:** that AWS's suffix is six alphanumerics.
   - **Inference:** that AWS can read a partial ARN whose name ends in `-` and six characters as a full ARN. That is the reason a deny should match both readings.

**Why the allow stays exact.** If an allow on `N` also matched `N-XXXXXX`, a partial ARN to a secret really named `N-XXXXXX` would be allowed under that allow.

**Cost.** An allow on `prod/db` does not cover full-ARN reads of `prod/db`; they ask.
- The pattern language has only `prefix*`, so the person can widen only to `prod/db-*`, which takes in every secret named `prod/db-…`.
- Resolving the full ARN to its name exactly would need a `DescribeSecret` lookup per call. I have not sized that.

## Scope

- **Covered:** the C90 diff in `gate/` (classifier, intent, account checks, AWS gate, flow, served gate), and the full-ARN question.
- **Left out:**
  - the design doc and `DECISIONS.md` edits;
  - whether a standing deny keyed on a full-ARN target matches the same secret by name;
  - the e2e change.
