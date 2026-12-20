/**
 * Builds broker authorize calls for classifier tests, with the body hash the
 * broker would send.
 */
import { Effect } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import type { AuthorizeRequest } from "../../authorize-request"
import type { CommitSha } from "../classified-action"
import { sha256, utf8 } from "../../digest"
import { type InMemoryResolverData, Resolver } from "../resolver"
import type { JsonValue } from "./json"

export interface RequestOptions {
  /** A JSON value is serialized and sent as `application/json`; a string or bytes go as is. */
  readonly body?: JsonValue | Uint8Array
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
  /** Overrides the hash of the body. */
  readonly bodySha256?: string
}

const isBytes = (body: JsonValue | Uint8Array): body is Uint8Array => body instanceof Uint8Array

export const request = (
  method: string,
  url: string,
  options: RequestOptions = {},
): Effect.Effect<AuthorizeRequest> =>
  Effect.gen(function* () {
    const body = options.body
    const bytes =
      body === undefined
        ? new Uint8Array()
        : isBytes(body)
          ? body
          : utf8(typeof body === "string" ? body : JSON.stringify(body))
    const jsonBody = body !== undefined && !isBytes(body) && typeof body !== "string"
    return {
      request_id: "req_1",
      gate: "github",
      agent_id: "laptop-claude",
      agent_addr: "192.0.2.10",
      credential_ids: ["github-main"],
      credential_stamps: { "github-main": "1".repeat(32) },
      method,
      url,
      headers: {
        ...(jsonBody ? { "content-type": "application/json; charset=utf-8" } : {}),
        ...options.headers,
      },
      body_b64: Base64Url.encode(bytes),
      body_truncated: options.truncated ?? false,
      body_sha256: options.bodySha256 ?? Hex.encode(yield* sha256(bytes)),
      signing: null,
    }
  })

export const headSha: CommitSha = "a".repeat(40)
export const newSha: CommitSha = "b".repeat(40)
export const zeroSha = "0".repeat(40)
/** The head of `main` in acme/web. */
export const mainSha: CommitSha = "c".repeat(40)
/** The commit tag `v1.0.0` points to in acme/web. */
export const releasedSha: CommitSha = "e".repeat(40)
/** The head of `feature` in acme/web. */
export const featureSha: CommitSha = "f".repeat(40)

/** The one asset of draft release 7. */
export const draftAsset = {
  id: 70,
  name: "app.tar.gz",
  size: 1024,
  digest: `sha256:${"d".repeat(64)}`,
  state: "uploaded",
  updatedAt: "2026-10-01T00:00:00Z",
}
/** The `assets` target of release 7 with `draftAsset`, and of a release with no assets. */
export const draftAssetsDigest = "sha256:ea7237e751b818abedc0a8c4969bd623421adcced25271fb87e6e92ba3921810"
export const noAssetsDigest = "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"

export const resolverData: InMemoryResolverData = {
  viewer: "octocat",
  nodes: [{ id: "PR_12", type: "PullRequest", repo: "acme/web", number: 12 }],
  pullRequests: [
    { repo: "acme/web", number: 12, base: "dev", headSha, title: "Fix", labels: ["bug"] },
  ],
  issues: [{ repo: "acme/web", number: 3, labels: ["bug", "LGTM"] }],
  defaultBranches: [{ repo: "acme/web", branch: "main" }],
  workflowRuns: [
    { repo: "acme/web", id: 123, event: "pull_request", path: ".github/workflows/ci.yml", ref: { name: "feature", tag: false } },
    { repo: "acme/web", id: 124, event: "push", path: ".github/workflows/deploy.yml", ref: { name: "main", tag: false } },
    // CodeQL default setup's run on a PR: no workflow file, and its check suite names no ref.
    { repo: "acme/web", id: 125, event: "dynamic", path: "github-code-scanning/codeql" },
  ],
  workflows: [{ repo: "acme/web", id: 4242, path: ".github/workflows/release.yml" }],
  releases: [
    { repo: "acme/web", id: 7, draft: true, tag: "v1.1.0", targetCommitish: "main", assets: [draftAsset] },
    { repo: "acme/web", id: 8, draft: false, tag: "v1.0.0", targetCommitish: "main", assets: [] },
  ],
  refs: [
    { repo: "acme/web", ref: "refs/heads/main", sha: mainSha },
    { repo: "acme/web", ref: "refs/heads/feature", sha: featureSha },
    { repo: "acme/web", ref: "refs/tags/v1.0.0", sha: releasedSha },
  ],
}

export const resolverLayer = Resolver.layerInMemory(resolverData)
