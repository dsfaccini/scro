/**
 * The credential GitHub lookups read with while the policy maps none (D185,
 * C149), and the GitHub credentials the proxy process holds.
 *
 * The proxy process assigns credential ids (C149): a fresh deployment's first
 * GitHub credential is `github-` and a random suffix, never the `github-main`
 * that `SCRO_GATE_PROXY_CREDENTIAL_ID` used to default to. So when that
 * variable is unset, lookups read with the one credential with the GitHub
 * gate the proxy process holds, which the credential read names
 * (`proxy/docs/seam.md` §8). With none, several, or a read that fails, there
 * is no such credential and every lookup that needs one fails: a failed
 * lookup never turns a decision into `allow`. Several GitHub tokens are one
 * per owner, which the policy's credential map routes; onboarding maps them.
 */
import { Effect } from "effect"
import { WebConfig } from "../../config"
import { type ProxyCredential, ProxyCredentials } from "../../proxy-credentials"

/** The GitHub gate's id: a GitHub credential carries it (C4). */
const githubGate = "github"

/** The proxy process's credentials with the GitHub gate, in its order; none when the read fails. */
export const githubCredentials: Effect.Effect<ReadonlyArray<ProxyCredential>, never, ProxyCredentials> = Effect.gen(function* () {
  const list = yield* Effect.orElseSucceed((yield* ProxyCredentials).list, () => [])
  return list.filter((c) => c.gate === githubGate)
})

/**
 * `SCRO_GATE_PROXY_CREDENTIAL_ID` when set, else the only credential with the
 * GitHub gate the proxy process holds, else none.
 */
export const githubLookupFallback: Effect.Effect<string | undefined, never, WebConfig | ProxyCredentials> = Effect.gen(function* () {
  const configured = (yield* WebConfig).brokerCredentialId
  if (configured !== undefined) return configured
  const github = yield* githubCredentials
  const [only] = github
  return github.length === 1 && only !== undefined ? only.id : undefined
})
