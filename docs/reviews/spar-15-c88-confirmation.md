# spar-15: confirmation pass on the spar-14 fixes (C88)

Reviewed at `origin/main` `a50665e`. spar-14 is `docs/reviews/spar-14-aws-gate-after-spar-13.md`.

"Verified" means run in a scratch extract of `a50665e` (`git archive`, then `bun install --frozen-lockfile`), or read in the code, this session. "Inference" marks claims not checked. No request reached AWS. The probes are not committed. They sit in `<scratchpad>/cram15/gate/`:

- `packages/core/src/aws/spar15.probe.test.ts`;
- `apps/web/src/server/aws/spar15.probe.test.ts`;
- `apps/web/src/server/aws/spar15b.probe.test.ts`;
- `packages/core/src/aws/spar14.probe.test.ts` and `apps/web/src/server/aws/spar14.probe.test.ts`, spar-14's probes copied over unchanged.

In that extract the core AWS suites and the web `aws`, `authorize`, `vault` and `approvals` suites pass. Only the seven spar-14 probes fail, and each fails on the assertion that stated its gap.

## 1. Each spar-14 item

| spar-14 | Status | Verified by |
| --- | --- | --- |
| §2.1 approval after a key pair moved | closed | spar-14's scenario: approval for `123456789012`, key pair re-sealed, STS names `999999999999`; the retry is now **denied** (`unapprovable`). |
| §2.2 path read grant | closed | A grant from a one-level read with filters `[Type=String, Label=prod]` no longer covers a recursive read, an unfiltered one, or one with fewer filters. It does cover the same filters in another order. A recursive grant covers a one-level read. |
| §2.3 parameter selector | closed, see §2.1 below | `/app/db:1`, `/app/db:prod` and `arn:aws:ssm:…:parameter/app/db:1` each give target `/app/db` with `parameterVersion`, and are denied under a deny on `/app/db`. A grant from `/app/x:1` covers neither `/app/x:2` nor `/app/x`. |
| §3.1 region pinned | closed | With no record, a failed check in `eu-west-1` is not reused for a `us-east-1` call; read: `mapped` takes only `call.signing.region`. |
| §3.2 no single flight or backoff | closed | Five concurrent calls with a new stamp send one `GetCallerIdentity`, and all five map. After a failure, the next call within 30 s sends none. When the first caller is interrupted mid-check, its waiter is left unmapped, the check in flight is cleared, and the next call checks again (`spar15b`). |
| §3.3 lookup stamp | closed | A `GetBucketPolicy` answer under another stamp now denies as unreviewable ("another credential stamp"). |
| §4.1 body digests | closed | The intent text of a `PutObject` with `x-amz-checksum-sha256` and `Content-MD5` holds neither value. Neither does a `CopyObject` with `x-amz-copy-source-if-match`, or a `CompleteMultipartUpload` whose part carries an `ETag` and a `ChecksumSHA256`. |
| §5 undecodable grant | closed | Read: `toGrant` logs a warning and skips the row for `active` and `live`; `gate.test.ts` covers it. |

## 2. What the fixes left or added

1. **A Secrets Manager reference by ARN slips past a deny on the secret's name.** This is older behaviour; C88 changes its shape only.
   - **Verified by probe** (core): under `allow secret.read secret: *` and `deny secret.read secret: prod/*`:
     - `GetParameter {"Name":"/aws/reference/secretsmanager/prod/db"}` is denied;
     - `…/prod/db:AWSPREVIOUS` is denied, with `parameterVersion: AWSPREVIOUS`;
     - `…/arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf` gives secret target **`arn`**, with `parameterVersion` `aws:secretsmanager:…:secret:prod/db-AbCdEf`, and is **allowed**.
   - **Verified** (same probe at `0a1a47e`): before C88 the target was the whole ARN string, and the call was allowed too.
   - **Inference:** whether SSM resolves a secret ARN after `/aws/reference/secretsmanager/`. Secret names hold no `:`, so a name-based reference is split correctly.
   - **Fix:** in the reference branch, parse a secret id that starts `arn:` as `SecretId` is parsed for Secrets Manager. Or refuse it, as the path reads under `/aws/reference/` are refused.

2. **The deny for a moved key pair says cram could not confirm the account, when it did.**
   - **Verified by probe:** in §2.1's scenario the check read `999999999999`. The deny says "cram has not confirmed which account aws-main is in … If it is mapped, its key pair was sealed again and cram could not confirm the account".
   - Only the gate's warning log names the account it read.
   - **Fix:** when the record reads the stamp in another account, say so in the deny, so the person knows to re-map rather than wait.

3. **Single flight: an interruption between registering the check and starting it.**
   - **Inference:** `mapped` puts the `Deferred` in `inFlight` and only then runs `check(...).pipe(Effect.onExit(...))`. If the fiber were interrupted between the two, the `Deferred` would never complete. Every later call for that stamp would then wait on it with no bound until the process restarts. That outcome is still fail closed, as an outage.
   - The steps between the two are synchronous, so I could not land an interruption there. The interruption I could land, mid-fetch, is handled.
   - **Fix (hardening):** register and run under `Effect.uninterruptibleMask`, restoring only the fetch. Or bound the `Deferred.await` by `accountCheckTimeout`.

## 3. The design call: an unapprovable ask is denied at once

I agree with it. Reasons:

- **It is the only consistent reading of §2.1.** Once an approval needs the intent's account to equal the call's mapped account, an approval opened for an unmapped call could never be consumed. Opening it would only ask the person to approve something that cannot run.
- **Allows are unchanged.** Default `allow` rows, and rules with no `account`, still allow an unmapped call. Grants already needed the account. So what changes is that the default `ask` rows deny until the person maps the credential, and the deny says how.
- **Transient failures are bounded.** A failed STS check after a re-seal turns asks into denies for up to 30 s per stamp, not into approvals that later expire. The 30 s backoff applies to every call with that stamp in every region. An agent that fails the first check in a region without STS only shortens its own window. Any later call outside the backoff that checks successfully maps the stamp for good.
- **The policy page still works with no mapping:** it checks through the fetch listener, not through an ask.

The one cost: before the first mapping, every default `ask` row denies, so an AWS credential is useful for little more than reads and inference until the person maps it. The deny text tells them to.

## Scope

- **Covered:** the C88 diff in `gate/` (flow, served gate, the AWS module and pages, account checks, lookups, classifier, grant, intent, present, grant store, vault approval).
- **Left out:**
  - the browser changes (`apps/web/browser/*`);
  - the design doc and glossary edits;
  - C88's hunt list for other body digests, beyond the members I probed (`Content-MD5`, `x-amz-checksum-sha256`, `x-amz-copy-source-if-match`, and a part's `ETag` and `ChecksumSHA256`).
