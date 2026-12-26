// Each action with words of its own, those words, and every operation the
// gate's tables place in it, against the reviewed list in
// `reach-words.reviewed.txt`. An operation that joins an action fails here
// until someone reads the action's words against it (C-sentence-approval-form).
//
// Azure and the LLM gate are not here: code places a request by its type, its
// path or its body, so no table names their operations. Neither is a request that its body
// moves to another action, nor `read`, whose words hold for any read.
import { describe, it } from "@effect/vitest"
import { expect } from "vitest"
import { operationActions } from "./aws/operation-actions"
import { awsReachWords } from "./aws/reach-words"
import { handRows } from "./cloudflare/hand-rows"
import { cloudflareModel } from "./cloudflare/models.gen"
import { operationAction } from "./cloudflare/operation-actions"
import { cloudflareReachPhrase, cloudflareReachWords } from "./cloudflare/reach-words"
import { machinesRows, mutationRows as flyMutations, registryRows, restRows, webRows } from "./fly/operation-actions"
import { flyReachWords } from "./fly/reach-words"
import { methodAction } from "./gcp/method-actions"
import { gcpDocuments } from "./gcp/models.gen"
import { gcpReachWords } from "./gcp/reach-words"
import { workspaceMethodAction } from "./googleworkspace/method-actions"
import { workspaceDocuments } from "./googleworkspace/models.gen"
import { workspaceReachWords } from "./googleworkspace/reach-words"
import { mutationRows as railwayMutations } from "./railway/mutation-actions"
import { railwayReachWords } from "./railway/reach-words"
import type { ReachPhrase } from "./sentence"

/** An operation, as a person reads it, and the actions the tables place it in. */
type Placed = readonly [operation: string, actions: ReadonlyArray<string>]

const steps = `For each action that changed:
1. Read its words, the "says" lines. They must name what each of its operations does, and nothing none of them does.
2. If they do not, change them in the gate's reach-words.ts.
3. Write reach-words.reviewed.txt again: bun run vitest run packages/core/src/reach-words.test.ts -u, in gate/.
`

const header = `The operations the gate's tables place in each action that has words of its own.
Not here: Azure, the LLM gate, the action read, and a request that its body moves to another action. An action with no operation below gets its requests only that way.
A test fails when this file and the tables differ. ${steps}`

const reviewed = (gate: string, words: Partial<Readonly<Record<string, ReachPhrase>>>, placed: ReadonlyArray<Placed>): ReadonlyArray<string> =>
  Object.entries(words)
    .filter(([action]) => action !== "read")
    .toSorted(([a], [b]) => (a < b ? -1 : 1))
    .map(([action, phrase]) => {
      const phrases = typeof phrase === "string" ? [phrase] : (phrase ?? [])
      const operations = placed.flatMap(([operation, actions]) => (actions.includes(action) ? [operation] : []))
      return [`${gate} ${action}`, ...phrases.map((p) => `  says: ${p}`), ...[...new Set(operations)].toSorted().map((o) => `  ${o}`), ""].join("\n")
    })

describe("the words of an action", () => {
  it("were read against every operation the tables place in it", async () => {
    const cloudflare = [...cloudflareModel.operations, ...handRows].map((op): Placed => [`${op.method} ${op.template}`, [operationAction(op).action]])
    const fly: ReadonlyArray<Placed> = [
      ...Object.entries(machinesRows).map(([id, row]): Placed => [id, [row.action]]),
      ...Object.entries(flyMutations).map(([field, action]): Placed => [`mutation ${field}`, [action]]),
      ...[...restRows, ...webRows, ...registryRows].map((row): Placed => [`${row.methods.join("|")} ${row.host}${row.template}`, [row.action]]),
    ]
    const gcp = gcpDocuments.flatMap((doc) => doc.methods.map(({ id }): Placed => [id, [methodAction(id) ?? ""]]))
    const googleworkspace: ReadonlyArray<Placed> = [
      ...workspaceDocuments.flatMap((doc) => doc.methods.map(({ id }): Placed => [id, [workspaceMethodAction(id) ?? ""]])),
      // Body-refined Google Workspace routes whose classifier moves them to another action.
      ["drive.files.create (with parents)", ["file.write"]],
      ["drive.files.update (with trashed: true)", ["file.trash"]],
      ["gmail.users.messages.modify (adding TRASH or SPAM)", ["mail.trash"]],
      ["gmail.users.messages.batchModify (adding TRASH or SPAM)", ["mail.trash"]],
      ["gmail.users.threads.modify (adding TRASH or SPAM)", ["mail.trash"]],
      ["calendar.events.patch (with status: cancelled)", ["event.delete"]],
      ["calendar.events.update (with status: cancelled)", ["event.delete"]],
    ]
    const railway = Object.entries(railwayMutations).map(([field, row]): Placed => [`mutation ${field}`, [row.action]])
    const aws = Object.entries(operationActions).flatMap(([service, rows]) =>
      Object.entries(rows).map(([operation, [action, , also = []]]): Placed => [`${service} ${operation}`, [action, ...also]]),
    )
    const text = [
      header,
      ...reviewed("aws", awsReachWords, aws),
      ...reviewed("cloudflare", cloudflareReachWords, cloudflare),
      ...reviewed("cloudflare on a container registry,", { "worker.deploy": cloudflareReachPhrase("worker.deploy", "registry/r") }, cloudflare.filter(([operation]) => operation.includes("/containers/registries/"))),
      ...reviewed("cloudflare on a secrets store,", { "secret.write": cloudflareReachPhrase("secret.write", "store/s") }, cloudflare.filter(([operation]) => operation.includes("/secrets_store/"))),
      ...reviewed("fly", flyReachWords, fly),
      ...reviewed("gcp", gcpReachWords, gcp),
      ...reviewed("googleworkspace", workspaceReachWords, googleworkspace),
      ...reviewed("railway", railwayReachWords, railway),
    ].join("\n")
    await expect(text, `An action's words or operations changed. ${steps}`).toMatchFileSnapshot("./reach-words.reviewed.txt")
  })
})
