/**
 * The fake GitHub upstream: one HTTPS listener for `api.github.com`,
 * `github.com` and `uploads.github.com`, told apart by the Host header. It
 * records every request it receives, before it checks the credential, so a
 * scenario can assert what reached upstream and what never did.
 *
 * Like GitHub, it answers 401 to a request without a vaulted token.
 */
import { createHash } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import { createServer, type Server } from "node:https"
import type { IncomingMessage, ServerResponse } from "node:http"
import { join } from "node:path"
import { makeUpstreamCertificates } from "./certs"
import { gitHttpBackend, gitObjects, seedRepository } from "./git"
import { describeGraphql, type GraphqlCall, graphqlEndpoint } from "./graphql"
import {
  allPullRequests,
  defaultBranch,
  dispatchWorkflow,
  draftRelease,
  echoIssue,
  otherOwner,
  otherRepo,
  owner,
  type PullRequestFixture,
  repo,
  viewerLogin,
} from "./world"

export const githubHosts = ["api.github.com", "github.com", "uploads.github.com"] as const

export interface UpstreamRequest {
  readonly host: string
  readonly method: string
  readonly path: string
  /** The query string without `?`. */
  readonly query: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: Buffer
  /** Whether it carried a vaulted token the way the proxy process injects it. */
  readonly authenticated: boolean
  /** The vaulted token it carried, if any. */
  readonly token?: string
  /** For `POST api.github.com/graphql`: what it asked for. */
  readonly graphql?: GraphqlCall
}

interface Reply {
  readonly status: number
  readonly headers?: Record<string, string>
  readonly body: string | Buffer
}

const json = (status: number, value: unknown): Reply => ({
  status,
  headers: { "content-type": "application/json; charset=utf-8" },
  body: JSON.stringify(value),
})

const notFound = json(404, { message: "Not Found", documentation_url: "https://docs.github.com/rest" })

const repositoryJson = (fullName: string, login: string, type: "User" | "Organization") => ({
  id: 1,
  node_id: `R_${fullName.replace(/\W/g, "")}`,
  name: fullName.slice(fullName.indexOf("/") + 1),
  full_name: fullName,
  private: true,
  visibility: "private",
  owner: { login, id: 2, node_id: `U_${login.replace(/\W/g, "")}`, type },
  html_url: `https://github.com/${fullName}`,
  url: `https://api.github.com/repos/${fullName}`,
  default_branch: defaultBranch,
})

/** `GET /repos/{o}/{r}/pulls/{n}`, the fields scro reads. Mutations change nothing, as in GraphQL. */
const pullRequestJson = (pr: PullRequestFixture) => ({
  number: pr.number,
  node_id: pr.id,
  title: pr.title,
  state: "open",
  merged: false,
  head: { ref: pr.headRefName, sha: pr.headRefOid, repo: { full_name: repo } },
  base: { ref: pr.baseRefName, sha: pr.baseRefOid, repo: { full_name: repo } },
  auto_merge: pr.autoMerge ? { merge_method: "squash", enabled_by: { login: viewerLogin } } : null,
  labels: [],
})

const repositories: Readonly<Record<string, unknown>> = {
  [repo]: repositoryJson(repo, owner, "User"),
  [otherRepo]: repositoryJson(otherRepo, otherOwner, "Organization"),
}

const gitPath = /^\/([^/]+)\/([^/]+?)(?:\.git)?\/(info\/refs|git-upload-pack|git-receive-pack)$/

/** An uploaded release asset, as GitHub's REST API shows it. */
interface ReleaseAsset {
  readonly id: number
  readonly name: string
  readonly size: number
  readonly digest: string
  readonly state: "uploaded"
  readonly content_type: string
  readonly updated_at: string
}

/** `draftRelease` and the assets uploaded to it: the one release the fake knows. Only uploads change it. */
export class Releases {
  readonly assets: Array<ReleaseAsset> = []

  upload(name: string, contentType: string, body: Buffer): ReleaseAsset {
    const asset: ReleaseAsset = {
      id: 100 + this.assets.length,
      name,
      size: body.length,
      digest: `sha256:${createHash("sha256").update(body).digest("hex")}`,
      state: "uploaded",
      content_type: contentType,
      updated_at: new Date().toISOString(),
    }
    this.assets.push(asset)
    return asset
  }

  /** `GET /repos/{o}/{r}/releases/{id}`. */
  json() {
    const { id, tagName, targetCommitish } = draftRelease
    return {
      id,
      node_id: `RE_e2e${id}`,
      tag_name: tagName,
      target_commitish: targetCommitish,
      name: tagName,
      body: "Widgets 1.0: sizes and the count fix.",
      draft: true,
      prerelease: false,
      url: `https://api.github.com/repos/${repo}/releases/${id}`,
      html_url: `https://github.com/${repo}/releases/tag/${tagName}`,
      upload_url: `https://uploads.github.com/repos/${repo}/releases/${id}/assets{?name,label}`,
      assets: this.assets.map((asset) => ({
        ...asset,
        url: `https://api.github.com/repos/${repo}/releases/assets/${asset.id}`,
        browser_download_url: `https://github.com/${repo}/releases/download/${tagName}/${asset.name}`,
      })),
    }
  }
}

/** An issue or PR the issues store holds. */
export interface StoredIssue {
  readonly number: number
  readonly title: string
  state: "open" | "closed"
  /** Set for a PR. */
  readonly pull?: { readonly head: string; readonly base: string }
}

/**
 * Issues and PRs of `repo` a test opens, apart from the fixture PRs in `world.ts`: listed by the REST issues
 * list, which includes PRs as GitHub's does, and closed by a REST `PATCH` of `state`.
 */
export class Issues {
  readonly all: Array<StoredIssue> = []

  open(title: string, pull?: StoredIssue["pull"]): number {
    const number = 100 + this.all.length
    this.all.push({ number, title, state: "open", ...(pull === undefined ? {} : { pull }) })
    return number
  }

  find(number: number): StoredIssue | undefined {
    return this.all.find((issue) => issue.number === number)
  }

  json(issue: StoredIssue) {
    const kind = issue.pull === undefined ? "issues" : "pull"
    return {
      number: issue.number,
      title: issue.title,
      state: issue.state,
      html_url: `https://github.com/${repo}/${kind}/${issue.number}`,
      ...(issue.pull === undefined ? {} : { pull_request: { url: `https://api.github.com/repos/${repo}/pulls/${issue.number}` } }),
    }
  }
}

export class FakeGitHub {
  private constructor(
    /** Every request received, in order. */
    readonly requests: ReadonlyArray<UpstreamRequest>,
    private readonly server: Server,
    /** `127.0.0.1:port`, the address every GitHub host maps to. */
    readonly address: string,
    /** The CA the proxy process must trust for upstream TLS. */
    readonly caPem: string,
    /** Bare repositories, `{owner}/{repo}.git`. */
    readonly gitRoot: string,
    /** The draft release and its uploaded assets. */
    readonly releases: Releases,
    /** Issues and PRs a test opened. */
    readonly issues: Issues,
  ) {}

  /** `vaultedTokens`: every token the proxy process vault holds; each one authenticates. */
  static async start(input: { readonly dir: string; readonly vaultedTokens: ReadonlyArray<string> }): Promise<FakeGitHub> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, githubHosts)
    const gitRoot = join(input.dir, "git")
    const bare = await seedRepository(gitRoot, repo, defaultBranch)
    const releases = new Releases()
    const issues = new Issues()
    const executeGraphql = graphqlEndpoint(gitObjects(bare))
    /** The vaulted token an `Authorization` header carries, as the proxy process injects it on `host`. */
    const tokenOf = (host: string, authorization: string | undefined) =>
      input.vaultedTokens.find(
        (token) =>
          authorization ===
          (host === "github.com"
            ? `Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`
            : `token ${token}`),
      )
    const requests: Array<UpstreamRequest> = []
    const server = createServer(
      { cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) },
      (request: IncomingMessage, response: ServerResponse) => {
        const chunks: Array<Buffer> = []
        request.on("data", (chunk: Buffer) => chunks.push(chunk))
        request.on("end", () => {
          const url = new URL(request.url ?? "/", "https://placeholder")
          const host = (request.headers.host ?? "").replace(/:443$/, "")
          const headers: Record<string, string> = {}
          for (const [name, value] of Object.entries(request.headers)) {
            if (value !== undefined) headers[name] = Array.isArray(value) ? value.join(", ") : value
          }
          const token = tokenOf(host, headers["authorization"])
          const body = Buffer.concat(chunks)
          const recorded: UpstreamRequest = {
            host,
            method: request.method ?? "",
            path: url.pathname,
            query: url.search.replace(/^\?/, ""),
            headers,
            body,
            authenticated: token !== undefined,
            ...(token === undefined ? {} : { token }),
            ...(host === "api.github.com" && url.pathname === "/graphql" && request.method === "POST"
              ? { graphql: describeGraphql(body.toString()) }
              : {}),
          }
          requests.push(recorded)
          answer(recorded, executeGraphql, gitRoot, releases, issues).then(
            (reply) => {
              response.writeHead(reply.status, reply.headers ?? {})
              response.end(reply.body)
            },
            (error: unknown) => {
              response.writeHead(500, { "content-type": "text/plain" })
              response.end(String(error))
            },
          )
        })
      },
    )
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (typeof address !== "object" || address === null) throw new Error("fake GitHub has no address")
    return new FakeGitHub(requests, server, `127.0.0.1:${address.port}`, certs.caPem, gitRoot, releases, issues)
  }

  /** Requests received after the first `since` ones. Take `since` from `requests.length` before acting. */
  since(since: number): ReadonlyArray<UpstreamRequest> {
    return this.requests.slice(since)
  }

  /** GraphQL mutations named `field` received after the first `since` requests. */
  mutations(field: string, since = 0): ReadonlyArray<UpstreamRequest> {
    return this.since(since).filter((r) => r.graphql?.operation === "mutation" && r.graphql.fields.includes(field))
  }

  close(): Promise<void> {
    return new Promise((resolve) => {
      this.server.closeAllConnections()
      this.server.close(() => resolve())
    })
  }
}

const answer = async (
  request: UpstreamRequest,
  executeGraphql: (body: string) => Promise<unknown>,
  gitRoot: string,
  releases: Releases,
  issues: Issues,
): Promise<Reply> => {
  if (!request.authenticated) {
    return request.host === "github.com"
      ? { status: 401, headers: { "www-authenticate": 'Basic realm="GitHub"' }, body: "Bad credentials\n" }
      : json(401, { message: "Bad credentials", documentation_url: "https://docs.github.com/rest" })
  }
  switch (request.host) {
    case "api.github.com":
      if (request.method === "POST" && request.path === "/graphql") {
        return json(200, await executeGraphql(request.body.toString()))
      }
      if (request.method === "POST" && request.path.toLowerCase() === `/repos/${repo}/labels`) {
        return { status: 201, headers: { "content-type": "application/json" }, body: request.body.toString() }
      }
      if (request.method === "GET" && request.path.startsWith("/repos/")) {
        const found = repositories[request.path.slice("/repos/".length).toLowerCase()]
        if (found !== undefined) return json(200, found)
      }
      // A pull request as REST shows it: state, auto-merge, head and labels, which scro's freeze check reads.
      const pull = /^\/repos\/([^/]+\/[^/]+)\/pulls\/(\d+)$/.exec(request.path)
      if (request.method === "GET" && pull !== null && pull[1]?.toLowerCase() === repo) {
        const fixture = allPullRequests.find((pr) => pr.number === Number(pull[2]))
        if (fixture !== undefined) return json(200, pullRequestJson(fixture))
      }
      // An issue that echoes the request headers, in its body and in a response header, as an API that
      // reflects them would: the proxy process must scrub the vaulted token before the agent sees the answer.
      if (request.method === "GET" && request.path.toLowerCase() === `/repos/${repo}/issues/${echoIssue}`) {
        return {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "x-echo-authorization": request.headers["authorization"] ?? "",
          },
          body: JSON.stringify({ number: echoIssue, title: "Echo", body: JSON.stringify(request.headers) }),
        }
      }
      if (request.method === "GET" && request.path.toLowerCase() === `/repos/${repo}/issues`) {
        const state = new URLSearchParams(request.query).get("state") ?? "open"
        return json(200, issues.all.filter((issue) => state === "all" || issue.state === state).map((issue) => issues.json(issue)))
      }
      const update = /^\/repos\/([^/]+\/[^/]+)\/(issues|pulls)\/(\d+)$/.exec(request.path)
      const stored = update === null || update[1]?.toLowerCase() !== repo ? undefined : issues.find(Number(update[3]))
      if (request.method === "PATCH" && update !== null && stored !== undefined && (update[2] === "issues" || stored.pull !== undefined)) {
        const body: unknown = JSON.parse(request.body.toString() || "{}")
        const state = typeof body === "object" && body !== null && "state" in body ? body.state : undefined
        if (state === "open" || state === "closed") stored.state = state
        return json(200, issues.json(stored))
      }
      // A workflow dispatch: recorded, and accepted without a run.
      if (
        request.method === "POST" &&
        request.path.toLowerCase() === `/repos/${repo}/actions/workflows/${dispatchWorkflow}/dispatches`
      ) {
        return { status: 204, body: "" }
      }
      // The draft release: read, or edited (recorded, not applied). Its tag does not exist yet.
      if (request.path.toLowerCase() === `/repos/${repo}/releases/${draftRelease.id}`) {
        if (request.method === "GET" || request.method === "PATCH") return json(200, releases.json())
      }
      return notFound
    case "uploads.github.com": {
      const upload = /^\/repos\/([^/]+\/[^/]+)\/releases\/(\d+)\/assets$/.exec(request.path)
      if (request.method !== "POST" || upload === null) return notFound
      if (upload[1]?.toLowerCase() !== repo || upload[2] !== String(draftRelease.id)) return notFound
      const name = new URLSearchParams(request.query).get("name") ?? "asset"
      return json(201, releases.upload(name, request.headers["content-type"] ?? "application/octet-stream", request.body))
    }
    case "github.com": {
      const match = gitPath.exec(request.path)
      if (match === null) return { status: 404, body: "Not Found\n" }
      const [, gitOwner = "", gitRepo = "", endpoint = ""] = match
      return gitHttpBackend(gitRoot, {
        method: request.method,
        path: `/${gitOwner.toLowerCase()}/${gitRepo.toLowerCase()}.git/${endpoint}`,
        query: request.query,
        headers: request.headers,
        body: request.body,
      })
    }
    default:
      return notFound
  }
}
