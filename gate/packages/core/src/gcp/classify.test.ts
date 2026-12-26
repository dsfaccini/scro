/**
 * The Google Cloud classifier (`classify.ts`, `read.ts`): every vendored
 * method classifies through a request built from its template; the hostile
 * paths are `Unclassified`; and each action of the table classifies from a
 * real request, as google-genai, the Anthropic Vertex client and gcloud
 * send it.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { Base64Url } from "effect/encoding"
import { utf8 } from "../digest"
import { type GcpActionName, gcpActionNames } from "./actions"
import { classifyGcpCall, type GcpAction, type GcpClassification } from "./classify"
import { gcpGrantScopeFor } from "./grant"
import { methodAction } from "./method-actions"
import type { GcpApi } from "./model"
import { gcpDocuments } from "./models.gen"
import { gcpDefaultPolicy } from "./policy"
import { reviewedOverlaps } from "./upkeep"

interface Sent {
  readonly method: string
  readonly url: string
  readonly body?: string | object
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
}

const call = (sent: Sent) => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  return {
    method: sent.method,
    url: sent.url,
    headers: sent.headers ?? {},
    body_b64: Base64Url.encode(utf8(text)),
    body_truncated: sent.truncated ?? false,
  }
}

const classify = (sent: Sent): Result.Result<GcpClassification, { readonly code: string; readonly message: string }> => classifyGcpCall(call(sent))

const classified = (sent: Sent): GcpClassification => {
  const out = classify(sent)
  if (Result.isFailure(out)) throw new Error(`${sent.method} ${sent.url}: ${out.failure.code}: ${out.failure.message}`)
  return out.success
}

const refused = (sent: Sent): string => {
  const out = classify(sent)
  if (Result.isSuccess(out)) throw new Error(`${sent.method} ${sent.url} classified as ${out.success.method}`)
  return out.failure.code
}

/** Each action as `[action, resource]`, for a compact comparison. */
const actions = (sent: Sent): ReadonlyArray<readonly [GcpActionName, string | undefined]> =>
  classified(sent).actions.map((a: GcpAction) => [a.action, a.resource])

const hostOf: Readonly<Record<GcpApi, string>> = {
  aiplatform: "aiplatform.googleapis.com",
  speech: "speech.googleapis.com",
  storage: "storage.googleapis.com",
  iam: "iam.googleapis.com",
  cloudresourcemanager: "cloudresourcemanager.googleapis.com",
}

const sample = (template: string): string =>
  template.replace(/\{([A-Za-z0-9_]+)\}/g, (_, name: string) =>
    name === "locationsId" ? "us-central1" : name === "projectsId" || name === "projectId" ? "p1" : name.toLowerCase().includes("bucket") ? "bkt" : "x1",
  )

const vertex = "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1"
const vertexBeta = "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/p1/locations/us-central1"
const storage = "https://storage.googleapis.com"

describe("every vendored method", () => {
  it("classifies a request built from each of its templates to itself and its row", () => {
    const off: Array<string> = []
    const losers = new Set(reviewedOverlaps.map((o) => o.split(" ")[2]))
    for (const doc of gcpDocuments) {
      for (const m of doc.methods) {
        for (const [kind, template] of [["api", m.template], ...(m.media ?? []).map((p) => [p.kind, p.template])]) {
          const url = `https://${hostOf[doc.api]}${sample(template ?? "")}`
          const out = classify({ method: m.httpMethod, url })
          if (Result.isFailure(out)) {
            off.push(`${doc.name} ${m.id} ${kind}: ${out.failure.message}`)
            continue
          }
          if (out.success.method !== m.id && !losers.has(m.id)) off.push(`${doc.name} ${m.id} ${kind}: matched ${out.success.method}`)
          const want = m.id === "storage.objects.get" && kind === "download" ? "object.read" : methodAction(m.id)
          if (out.success.method === m.id && out.success.actions[0]?.action !== want) off.push(`${doc.name} ${m.id} ${kind}: ${out.success.actions[0]?.action} not ${want}`)
        }
      }
    }
    assert.deepStrictEqual(off, [])
  })

  it("decides each reviewed overlap for the literal", () => {
    assert.strictEqual(classified({ method: "GET", url: "https://cloudresourcemanager.googleapis.com/v3/tagKeys/namespaced?name=p1%2Fenv" }).method, "cloudresourcemanager.tagKeys.getNamespaced")
    assert.strictEqual(classified({ method: "GET", url: "https://cloudresourcemanager.googleapis.com/v3/tagKeys/281478" }).method, "cloudresourcemanager.tagKeys.get")
    assert.strictEqual(classified({ method: "GET", url: "https://cloudresourcemanager.googleapis.com/v3/tagValues/namespaced?name=p1%2Fenv%2Fprod" }).method, "cloudresourcemanager.tagValues.getNamespaced")
    assert.strictEqual(classified({ method: "GET", url: "https://cloudresourcemanager.googleapis.com/v3/tagValues/1234" }).method, "cloudresourcemanager.tagValues.get")
  })
})

describe("hostile requests are Unclassified", () => {
  const generate = `${vertex}/publishers/google/models/gemini-2.5-flash:generateContent`
  it("refuses a double slash, an empty segment and a dot segment", () => {
    assert.strictEqual(refused({ method: "POST", url: generate.replace("/projects/", "//projects/") }), "bad-encoding")
    assert.strictEqual(refused({ method: "GET", url: `${vertex}/endpoints/` }), "bad-encoding")
    assert.strictEqual(refused({ method: "GET", url: `${vertex}/endpoints/../endpoints/e1` }), "bad-encoding")
  })

  it("refuses an encoded / inside a {name} segment, and an encoded :", () => {
    assert.strictEqual(refused({ method: "GET", url: `${vertex}/endpoints/e1%2Fx` }), "bad-encoding")
    assert.strictEqual(refused({ method: "POST", url: `${vertex}/endpoints/e1%3Apredict` }), "bad-encoding")
  })

  it("refuses an encoded / in a Storage segment other than an object name", () => {
    assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt%2Fx/o/a.txt?alt=media` }), "bad-encoding")
    assert.strictEqual(refused({ method: "GET", url: `${storage}/download/storage/v1/b/bkt%2Fx/o/a.txt?alt=media` }), "bad-encoding")
    assert.strictEqual(refused({ method: "POST", url: `${storage}/storage/v1/b/src/o/a.txt/copyTo/b/dst%2Fx/o/b.txt`, body: {} }), "bad-encoding")
    assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a.txt/acl/user%2Fx` }), "bad-encoding")
    assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/managedFolders/a%2Fb` }), "bad-encoding")
    // At the name's edge or twice in a row, as the proxy's allowlist refuses it.
    for (const object of ["dir%2F", "%2Fa.txt", "dir%2F%2Fa.txt"]) {
      assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/${object}?alt=media` }), "bad-encoding", object)
      assert.strictEqual(refused({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/a.txt/moveTo/o/${object}` }), "bad-encoding", object)
    }
  })

  it("refuses a :verb on the wrong method, or one the template lacks", () => {
    assert.strictEqual(refused({ method: "GET", url: `${vertex}/endpoints/e1:predict` }), "no-method")
    assert.strictEqual(refused({ method: "POST", url: `${vertex}/endpoints/e1:exfiltrate` }), "no-method")
    assert.strictEqual(refused({ method: "POST", url: `${vertex}/endpoints/e1:predict:x` }), "no-method")
    assert.strictEqual(refused({ method: "GET", url: `${vertex}/endpoints/e1` .replace("e1", "e1:") }), "no-method")
  })

  it("refuses a version the host does not serve", () => {
    assert.strictEqual(refused({ method: "POST", url: generate.replace("/v1/", "/v2/") }), "no-method")
    assert.strictEqual(refused({ method: "GET", url: "https://iam.googleapis.com/v2/projects/p1/serviceAccounts" }), "no-method")
    assert.strictEqual(refused({ method: "GET", url: "https://storage.googleapis.com/storage/v2/b/bkt" }), "no-method")
    assert.strictEqual(refused({ method: "GET", url: "https://cloudresourcemanager.googleapis.com/v1beta1/projects/p1" }), "no-method")
  })

  it("refuses a host outside the Google host table", () => {
    for (const host of ["iamcredentials.googleapis.com", "sts.googleapis.com", "bkt.storage.googleapis.com", "us-central1-aiplatform.example.com", "Us-central1-aiplatform.googleapis.com", "x1-aiplatform.googleapis.com", "aiplatform.mtls.googleapis.com"]) {
      assert.include(["host", "bad-url"], refused({ method: "GET", url: `https://${host}/v1/projects/p1` }), host)
    }
  })

  it("refuses a regional host whose path names another location", () => {
    assert.strictEqual(refused({ method: "POST", url: generate.replace("locations/us-central1", "locations/europe-west4") }), "location")
    assert.strictEqual(refused({ method: "GET", url: "https://aiplatform.eu.rep.googleapis.com/v1/projects/p1/locations/us/endpoints" }), "location")
  })

  it("refuses a credential or upload session in the query, and a value it reads twice", () => {
    for (const q of ["key=k", "access_token=t", "oauth_token=t", "upload_id=u", "Key=k", "%6Bey=k"]) {
      assert.strictEqual(refused({ method: "POST", url: `${generate}?${q}` }), "query-authentication", q)
    }
    assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a?alt=json&alt=media` }), "repeated-name")
  })

  it("refuses a query Go's url.ParseQuery refuses: a raw ; or a bad escape, in any pair", () => {
    for (const q of ["alt=media;x=1", "a;b", "x=%zz", "x=%4", "%g1=1", "x=1&y=%"]) {
      assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a?${q}` }), "bad-encoding", q)
    }
  })

  it("refuses alt given twice as alt or $alt, and every system parameter but $alt", () => {
    for (const q of ["alt=json&$alt=media", "$alt=json&$alt=media", "%24alt=media&alt=json", "%61lt=json&alt=media"]) {
      assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a?${q}` }), "repeated-name", q)
    }
    for (const q of ["$ct=text/plain", "$key=k", "$fields=name", "%24userProject=p2", "$Alt=media"]) {
      assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a?${q}` }), "system-parameter", q)
    }
  })

  it("refuses a Storage path outside the JSON API", () => {
    assert.strictEqual(refused({ method: "GET", url: `${storage}/bkt/a.txt` }), "no-method")
    assert.strictEqual(refused({ method: "POST", url: `${storage}/batch/storage/v1` }), "no-method")
  })
})

describe("each action from a real request", () => {
  it("read: Vertex AI, Storage, IAM and Resource Manager metadata", () => {
    assert.deepStrictEqual(actions({ method: "GET", url: `${vertex}/endpoints` }), [["read", "projects/p1/locations/us-central1/endpoints"]])
    assert.deepStrictEqual(actions({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a.txt` }), [["read", "gs://bkt/a.txt"]])
    assert.deepStrictEqual(actions({ method: "GET", url: `${storage}/storage/v1/b/bkt/o?prefix=cassettes/&alt=json` }), [["read", "gs://bkt"]])
    assert.deepStrictEqual(actions({ method: "POST", url: "https://cloudresourcemanager.googleapis.com/v1/projects/p1:getIamPolicy", body: {} }), [["read", "projects/p1"]])
    assert.deepStrictEqual(actions({ method: "POST", url: "https://iam.googleapis.com/v1/roles:queryGrantableRoles", body: {} }), [["read", "roles"]])
  })

  it("vertex.invoke: google-genai generateContent, streamGenerateContent and countTokens, at v1 and v1beta1", () => {
    const body = { contents: [{ role: "user", parts: [{ text: "What is the capital of France?" }] }], generationConfig: { temperature: 0 } }
    for (const verb of ["generateContent", "streamGenerateContent?alt=sse", "countTokens", "generateContent?$alt=json%3Benum-encoding%3Dint"]) {
      for (const base of [vertex, vertexBeta]) {
        const out = classified({ method: "POST", url: `${base}/publishers/google/models/gemini-2.5-flash:${verb}`, body })
        assert.deepStrictEqual(
          out.actions.map((a) => [a.action, a.targets]),
          [["vertex.invoke", { project: "p1", location: "us-central1", model: "google/gemini-2.5-flash" }]],
        )
        assert.deepStrictEqual(out.bodyMembers, ["contents", "generationConfig"])
      }
    }
    assert.deepStrictEqual(actions({ method: "POST", url: "https://aiplatform.googleapis.com/v1beta1/projects/p1/locations/global/publishers/google/models/gemini-2.5-flash:generateContent", body }), [
      ["vertex.invoke", "projects/p1/locations/global/publishers/google/models/gemini-2.5-flash"],
    ])
  })

  it("vertex.invoke: the Anthropic Vertex client's rawPredict, streamRawPredict and count-tokens", () => {
    const body = { anthropic_version: "vertex-2023-10-16", max_tokens: 64, messages: [{ role: "user", content: "hi" }] }
    const base = "https://us-east5-aiplatform.googleapis.com/v1/projects/p1/locations/us-east5/publishers/anthropic/models"
    assert.deepStrictEqual(actions({ method: "POST", url: `${base}/claude-sonnet-4@20250514:rawPredict`, body }), [
      ["vertex.invoke", "projects/p1/locations/us-east5/publishers/anthropic/models/claude-sonnet-4@20250514"],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${base}/claude-sonnet-4@20250514:streamRawPredict`, body, headers: { "anthropic-beta": "x" } }), [
      ["vertex.invoke", "projects/p1/locations/us-east5/publishers/anthropic/models/claude-sonnet-4@20250514"],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${base}/count-tokens:rawPredict`, body }), [["vertex.invoke", "projects/p1/locations/us-east5/publishers/anthropic/models/count-tokens"]])
  })

  it("vertex.invoke on the multi-region hosts", () => {
    assert.deepStrictEqual(actions({ method: "POST", url: "https://aiplatform.us.rep.googleapis.com/v1/projects/p1/locations/us/publishers/google/models/m:predict", body: {} }), [
      ["vertex.invoke", "projects/p1/locations/us/publishers/google/models/m"],
    ])
    assert.deepStrictEqual(classified({ method: "POST", url: "https://eu-aiplatform.googleapis.com/v1/projects/p1/locations/eu/endpoints/e1:predict", body: {} }).actions[0]?.targets, {
      project: "p1",
      location: "eu",
      endpoint: "e1",
    })
  })

  it("object.read and object.write beside a Vertex AI call, for each gs:// URI at any depth", () => {
    const body = {
      contents: [{ role: "user", parts: [{ fileData: { fileUri: " GS://media/cat.png ", mimeType: "image/png" } }, { text: "gs://bkt/notes.txt" }] }],
    }
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}/publishers/google/models/gemini-2.5-flash:generateContent`, body }), [
      ["vertex.invoke", "projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash"],
      ["object.read", "gs://media/cat.png"],
      ["object.read", "gs://bkt/notes.txt"],
    ])
    // Veo writes its videos under `storageUri`.
    const veo = classified({ method: "POST", url: `${vertex}/publishers/google/models/veo-3.0-generate-001:predictLongRunning`, body: { instances: [{ prompt: "a cat" }], parameters: { storageUri: "gs://out/videos/" } } })
    assert.deepStrictEqual(veo.actions.map((a) => [a.action, a.resource, a.resourceSet]), [
      ["vertex.invoke", "projects/p1/locations/us-central1/publishers/google/models/veo-3.0-generate-001", undefined],
      ["object.write", "gs://out/videos/", true],
    ])
  })

  it("a cut or non-JSON Vertex AI body asks: object.read with its targets unknown, and the finding", () => {
    const out = classified({ method: "POST", url: `${vertex}/publishers/google/models/gemini-2.5-flash:generateContent`, body: '{"contents":[', truncated: true })
    assert.deepStrictEqual(out.findings, [{ kind: "body-not-read" }])
    assert.deepStrictEqual(out.actions.slice(1).map((a) => [a.action, a.resource, a.unknown]), [
      ["object.read", undefined, ["bucket", "object"]],
      ["iam.act_as", undefined, ["serviceAccount"]],
      ["vertex.data_read", undefined, []],
    ])
    assert.deepStrictEqual(classified({ method: "POST", url: `${vertex}/endpoints/e1:predict`, body: "{bad" }).findings, [{ kind: "body-not-json" }])
  })

  it("vertex.data_read: each RAG corpus and Vertex AI Search store a model call retrieves from, in either case form", () => {
    const generate = `${vertex}/publishers/google/models/gemini-2.5-flash:generateContent`
    const corpus = "projects/p2/locations/europe-west4/ragCorpora/c1"
    const dataStore = "projects/p1/locations/global/collections/default_collection/dataStores/d1"
    const engine = "projects/p1/locations/global/collections/default_collection/engines/e1"
    const reads = (body: object, url = generate) => classified({ method: "POST", url, body }).actions.filter((a) => a.action === "vertex.data_read").map((a) => [a.resource, a.targets])
    const contents = [{ role: "user", parts: [{ text: "q" }] }]
    assert.deepStrictEqual(reads({ contents, tools: [{ retrieval: { vertexRagStore: { ragResources: [{ ragCorpus: corpus, ragFileIds: ["f1"] }], similarityTopK: 5 } } }] }), [
      [corpus, { project: "p2", location: "europe-west4" }],
    ])
    assert.deepStrictEqual(reads({ contents, tools: [{ retrieval: { vertex_rag_store: { rag_resources: [{ rag_corpus: corpus }] } } }] }), [[corpus, { project: "p2", location: "europe-west4" }]])
    assert.deepStrictEqual(reads({ contents, tools: [{ retrieval: { vertexRagStore: { ragCorpora: [corpus] } } }] }, generate.replace("/v1/", "/v1beta1/")), [
      [corpus, { project: "p2", location: "europe-west4" }],
    ])
    assert.deepStrictEqual(reads({ contents, tools: [{ retrieval: { vertexAiSearch: { datastore: dataStore } } }, { retrieval: { vertex_ai_search: { engine, data_store_specs: [{ data_store: dataStore, filter: "x" }] } } }] }), [
      [dataStore, { project: "p1", location: "global" }],
      [engine, { project: "p1", location: "global" }],
    ])
    assert.deepStrictEqual(reads({ contents, tools: [{ retrieval: { vertexAiSearch: { datastore: dataStore } } }] }, `${vertex}/endpoints/e1:streamGenerateContent?alt=sse`), [
      [dataStore, { project: "p1", location: "global" }],
    ])
    // A member the gate does not know, a name that is not a full resource name, or no store at all: one with no resource, which asks.
    for (const retrieval of [
      { externalApi: { apiSpec: "ELASTIC_SEARCH", endpoint: "https://es.example" } },
      { vertexRagStore: { ragResources: [{ ragCorpus: "c1" }] } },
      { vertexRagStore: { ragResources: [{ ragCorpus: `${corpus}/../../c2` }] } },
      { vertexRagStore: { ragResources: [{ ragCorpus: corpus, ragCorpusNames: ["x"] }] } },
      { vertexRagStore: {} },
      { vertexAiSearch: { filter: "x" } },
      "projects/p1/locations/us-central1/ragCorpora/c1",
    ]) {
      assert.deepStrictEqual(reads({ contents, tools: [{ retrieval }] }), [[undefined, {}]], JSON.stringify(retrieval))
    }
    // Public grounding reads no store.
    assert.deepStrictEqual(reads({ contents, tools: [{ googleSearch: {} }, { urlContext: {} }, { googleMaps: {} }, { googleSearchRetrieval: {} }] }), [])
    // A cut body may hide a retrieval tool.
    const cut = classified({ method: "POST", url: generate, body: '{"contents":[', truncated: true })
    assert.deepStrictEqual(cut.actions.slice(1).map((a) => [a.action, a.resource]), [
      ["object.read", undefined],
      ["iam.act_as", undefined],
      ["vertex.data_read", undefined],
    ])
    // A context cache keeps the tools a later call retrieves with.
    assert.deepStrictEqual(reads({ model: "m", tools: [{ retrieval: { vertexRagStore: { ragResources: [{ ragCorpus: corpus }] } } }] }, `${vertex}/cachedContents`), [[corpus, { project: "p2", location: "europe-west4" }]])

    // Agents create/patch (v1 and v1beta1) emit vertex.data_read alongside write.other.
    for (const [method, url, expectedResource] of [
      ["POST", `${vertex}/agents`, "projects/p1/locations/us-central1/agents"],
      ["PATCH", `${vertex}/agents/ag1`, "projects/p1/locations/us-central1/agents/ag1"],
      ["POST", `${vertexBeta}/agents`, "projects/p1/locations/us-central1/agents"],
      ["PATCH", `${vertexBeta}/agents/ag1`, "projects/p1/locations/us-central1/agents/ag1"],
    ] as const) {
      const ragOut = classified({
        method,
        url,
        body: { tools: [{ retrieval: { vertexRagStore: { ragResources: [{ ragCorpus: corpus }] } } }] },
      })
      assert.deepStrictEqual(
        ragOut.actions.map((a) => [a.action, a.resource]),
        [
          ["write.other", expectedResource],
          ["vertex.data_read", corpus],
        ],
        `${method} ${url} RAG`,
      )
      const searchOut = classified({
        method,
        url,
        body: { tools: [{ retrieval: { vertexAiSearch: { datastore: dataStore } } }] },
      })
      assert.deepStrictEqual(
        searchOut.actions.map((a) => [a.action, a.resource]),
        [
          ["write.other", expectedResource],
          ["vertex.data_read", dataStore],
        ],
        `${method} ${url} Search`,
      )
      const unknownOut = classified({
        method,
        url,
        body: { tools: [{ retrieval: { externalApi: { endpoint: "https://es.example" } } }] },
      })
      assert.deepStrictEqual(
        unknownOut.actions.map((a) => [a.action, a.resource]),
        [
          ["write.other", expectedResource],
          ["vertex.data_read", undefined],
        ],
        `${method} ${url} unknown retrieval`,
      )
      const cutOut = classified({
        method,
        url,
        body: '{"tools":[',
        truncated: true,
      })
      assert.deepStrictEqual(cutOut.findings, [{ kind: "body-not-read" }], `${method} ${url} cut findings`)
      assert.deepStrictEqual(
        cutOut.actions.map((a) => [a.action, a.resource]),
        [
          ["write.other", expectedResource],
          ["object.read", undefined],
          ["vertex.data_read", undefined],
        ],
        `${method} ${url} cut actions`,
      )
    }
  })

  it("vertex.data_read: the methods that read the data a Vertex AI store holds", () => {
    const corpus = "projects/p1/locations/us-central1/ragCorpora/c1"
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}:retrieveContexts`, body: { vertex_rag_store: { rag_resources: [{ rag_corpus: corpus }] }, query: { text: "q" } } }), [
      ["vertex.data_read", "projects/p1/locations/us-central1"],
      ["vertex.data_read", corpus],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}:askContexts`, body: { query: { text: "q" }, tools: [{ retrieval: { vertexRagStore: { ragResources: [{ ragCorpus: corpus }] } } }] } }), [
      ["vertex.data_read", "projects/p1/locations/us-central1"],
      ["vertex.data_read", corpus],
    ])
    for (const [url, resource] of [
      [`${vertex}/reasoningEngines/r1/memories:retrieve`, "projects/p1/locations/us-central1/reasoningEngines/r1/memories"],
      [`${vertexBeta}/exampleStores/x1:searchExamples`, "projects/p1/locations/us-central1/exampleStores/x1"],
      [`${vertex}/featureOnlineStores/s1/featureViews/v1:fetchFeatureValues`, "projects/p1/locations/us-central1/featureOnlineStores/s1/featureViews/v1"],
      [`${vertex}/featureOnlineStores/s1/featureViews/v1:searchNearestEntities`, "projects/p1/locations/us-central1/featureOnlineStores/s1/featureViews/v1"],
    ] as const) {
      assert.deepStrictEqual(actions({ method: "POST", url, body: {} }), [["vertex.data_read", resource]], url)
    }
    // A skill's retrieve reads metadata of the skill, not a store's data.
    assert.strictEqual(methodAction("aiplatform.projects.locations.skills.retrieve"), "write.other")
  })

  it("vertex.cache_write, vertex.job_create with its buckets, and iam.act_as", () => {
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}/cachedContents`, body: { model: "projects/p1/locations/us-central1/publishers/google/models/gemini-2.5-flash" } }), [
      ["vertex.cache_write", "projects/p1/locations/us-central1/cachedContents"],
    ])
    const job = classified({
      method: "POST",
      url: `${vertex}/batchPredictionJobs`,
      body: {
        displayName: "batch",
        inputConfig: { instancesFormat: "jsonl", gcsSource: { uris: ["gs://in/requests-*.jsonl"] } },
        outputConfig: { predictionsFormat: "jsonl", gcsDestination: { outputUriPrefix: "gs://out/results" } },
        serviceAccount: "batch@p1.iam.gserviceaccount.com",
      },
    })
    assert.deepStrictEqual(job.actions.map((a) => [a.action, a.resource, a.resourceSet]), [
      ["vertex.job_create", "projects/p1/locations/us-central1/batchPredictionJobs", undefined],
      ["object.read", "gs://in/requests-", true],
      ["object.write", "gs://out/results", true],
      ["iam.act_as", "serviceAccounts/batch@p1.iam.gserviceaccount.com", undefined],
    ])
    assert.deepStrictEqual(
      actions({ method: "POST", url: `${vertex}/customJobs`, body: { jobSpec: { workerPoolSpecs: [], serviceAccount: "train@p1.iam.gserviceaccount.com" } } }),
      [
        ["vertex.job_create", "projects/p1/locations/us-central1/customJobs"],
        ["iam.act_as", "serviceAccounts/train@p1.iam.gserviceaccount.com"],
      ],
    )
  })

  it("reads a proto field name as its JSON name at every depth, and refuses an object that holds both", () => {
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}/customJobs`, body: { job_spec: { service_account: "owner@p.iam.gserviceaccount.com" } } }), [
      ["vertex.job_create", "projects/p1/locations/us-central1/customJobs"],
      ["iam.act_as", "serviceAccounts/owner@p.iam.gserviceaccount.com"],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}/customJobs`, body: { jobSpec: { service_account: "owner@p.iam.gserviceaccount.com" } } })[1], [
      "iam.act_as",
      "serviceAccounts/owner@p.iam.gserviceaccount.com",
    ])
    const job = classified({
      method: "POST",
      url: `${vertex}/batchPredictionJobs`,
      body: { output_config: { gcs_destination: { output_uri_prefix: "gs://out/results" } }, custom_service_account: "batch@p1.iam.gserviceaccount.com" },
    })
    assert.deepStrictEqual(job.actions.slice(1).map((a) => [a.action, a.resource, a.resourceSet]), [
      ["object.write", "gs://out/results", true],
      ["iam.act_as", "serviceAccounts/batch@p1.iam.gserviceaccount.com", undefined],
    ])
    const veo = classified({ method: "POST", url: `${vertex}/publishers/google/models/veo-3.0-generate-001:predictLongRunning`, body: { parameters: { storage_uri: "gs://out/videos" } } })
    assert.deepStrictEqual(veo.actions.slice(1).map((a) => [a.action, a.resource, a.resourceSet]), [["object.write", "gs://out/videos", true]])
    const bucket = classified({ method: "PATCH", url: `${storage}/storage/v1/b/bkt`, body: { default_object_acl: [{ entity: "allUsers", role: "READER" }] } })
    assert.deepStrictEqual([bucket.actions.map((a) => a.action), bucket.findings], [["bucket.write", "bucket.policy_write"], [{ kind: "public", where: "ACL" }]])
    const prevention = classified({ method: "PATCH", url: `${storage}/storage/v1/b/bkt`, body: { iam_configuration: { public_access_prevention: "inherited" } } })
    assert.deepStrictEqual([prevention.actions.map((a) => a.action), prevention.findings], [
      ["bucket.write", "bucket.policy_write"],
      [{ kind: "public", where: "iamConfiguration.publicAccessPrevention" }],
    ])
    for (const body of [
      `{"jobSpec":{"serviceAccount":"a@p1.iam.gserviceaccount.com","service_account":"owner@p.iam.gserviceaccount.com"}}`,
      `{"job_spec":{},"jobSpec":{"serviceAccount":"a@p1.iam.gserviceaccount.com"}}`,
    ]) {
      const out = classified({ method: "POST", url: `${vertex}/customJobs`, body })
      assert.deepStrictEqual([out.findings, out.actions.slice(1).map((a) => [a.action, a.resource, a.unknown])], [
        [{ kind: "body-not-json" }],
        [
          ["object.read", undefined, ["bucket", "object"]],
          ["iam.act_as", undefined, ["serviceAccount"]],
        ],
      ])
    }
    const both = classified({ method: "PATCH", url: `${storage}/storage/v1/b/bkt`, body: `{"defaultObjectAcl":[],"default_object_acl":[{"entity":"allUsers","role":"READER"}]}` })
    assert.deepStrictEqual([both.actions.map((a) => [a.action, a.resource, a.unknown]), both.findings], [
      [
        ["bucket.write", "gs://bkt", []],
        ["bucket.policy_write", "gs://bkt", []],
        ["bucket.export_write", "gs://bkt", []],
      ],
      [{ kind: "body-not-json" }],
    ])
  })

  it("vertex.spend_commit, vertex.token_mint and resource.policy_write", () => {
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}/endpoints/e1:deployModel`, body: { deployedModel: { model: "projects/p1/locations/us-central1/models/m1" } } }), [
      ["vertex.spend_commit", "projects/p1/locations/us-central1/endpoints/e1"],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${vertex}/featureOnlineStores/s1/featureViews/v1:generateFetchAccessToken`, body: {} }), [
      ["vertex.token_mint", "projects/p1/locations/us-central1/featureOnlineStores/s1/featureViews/v1"],
    ])
    const policy = classified({ method: "POST", url: `${vertexBeta}/endpoints/e1:setIamPolicy`, body: { policy: { bindings: [{ role: "roles/aiplatform.user", members: ["allAuthenticatedUsers"] }] } } })
    assert.deepStrictEqual([policy.actions.map((a) => a.action), policy.findings], [["resource.policy_write"], [{ kind: "public", where: "IAM policy" }]])
  })

  it("an object name with / in Storage's {object} segment, decoded once: get with alt=media, /download/, delete and patch", () => {
    const object = "cassettes%2Fvertex%2Fgemini%20test.yaml"
    const named = (sent: Sent) => classified(sent).actions.map((a) => [a.action, a.targets, a.resource])
    const target = { bucket: "bkt", object: "cassettes/vertex/gemini test.yaml" }
    const resource = "gs://bkt/cassettes/vertex/gemini test.yaml"
    assert.deepStrictEqual(named({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/${object}?alt=media` }), [["object.read", target, resource]])
    assert.deepStrictEqual(named({ method: "GET", url: `${storage}/download/storage/v1/b/bkt/o/${object}?alt=media` }), [["object.read", target, resource]])
    assert.deepStrictEqual(named({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/${object}` }), [["read", target, resource]])
    assert.deepStrictEqual(named({ method: "DELETE", url: `${storage}/storage/v1/b/bkt/o/${object}` }), [["object.delete", target, resource]])
    assert.deepStrictEqual(named({ method: "PATCH", url: `${storage}/storage/v1/b/bkt/o/${object}`, body: { contentType: "text/yaml" } }), [["object.write", target, resource]])
    // The other object paths, and each name of a copy and a move into its own target.
    assert.deepStrictEqual(named({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/${object}/acl` }), [["read", target, resource]])
    assert.deepStrictEqual(named({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/${object}/acl`, body: { entity: "user-a@example.com", role: "READER" } }), [
      ["bucket.policy_write", target, resource],
    ])
    assert.deepStrictEqual(named({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/${object}/restore?generation=1` }), [["object.write", target, resource]])
    assert.deepStrictEqual(
      named({ method: "POST", url: `${storage}/storage/v1/b/src/o/in%2F2026%2Fa.yaml/copyTo/b/dst/o/out%2Fa.yaml`, body: {} }),
      [
        ["object.write", { bucket: "dst", object: "out/a.yaml" }, "gs://dst/out/a.yaml"],
        ["object.read", { bucket: "src", object: "in/2026/a.yaml" }, "gs://src/in/2026/a.yaml"],
      ],
    )
    assert.deepStrictEqual(
      named({ method: "POST", url: `${storage}/storage/v1/b/src/o/in%2Fa.yaml/rewriteTo/b/dst/o/out%2Fa.yaml`, body: {} }).map(([a, , r]) => [a, r]),
      [
        ["object.write", "gs://dst/out/a.yaml"],
        ["object.read", "gs://src/in/a.yaml"],
      ],
    )
    assert.deepStrictEqual(named({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/tmp%2Fa.yaml/moveTo/o/cassettes%2Fa.yaml` }), [
      ["object.write", { bucket: "bkt", object: "cassettes/a.yaml" }, "gs://bkt/cassettes/a.yaml"],
      ["object.delete", { bucket: "bkt", object: "tmp/a.yaml" }, "gs://bkt/tmp/a.yaml"],
    ])
    assert.deepStrictEqual(named({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/all%2Fout.yaml/compose`, body: { sourceObjects: [{ name: "parts/a" }] } }), [
      ["object.write", { bucket: "bkt", object: "all/out.yaml" }, "gs://bkt/all/out.yaml"],
      ["object.read", { bucket: "bkt", object: "parts/a" }, "gs://bkt/parts/a"],
    ])
    // Decoded once: an encoded % is refused, so `%252F` never reaches the object as `%2F`.
    assert.strictEqual(refused({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a%252Fb?alt=media` }), "bad-encoding")
  })

  it("object.read: a Storage download by alt=media or /download/, a copy source and a compose source", () => {
    assert.deepStrictEqual(actions({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a.txt?alt=media` }), [["object.read", "gs://bkt/a.txt"]])
    for (const q of ["$alt=media", "%24alt=media", "%61lt=media", "alt=%6Dedia", "alt=json+", "$alt=json%3Benum-encoding%3Dint"]) {
      assert.deepStrictEqual(actions({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a.txt?${q}` }), [["object.read", "gs://bkt/a.txt"]], q)
    }
    assert.deepStrictEqual(actions({ method: "GET", url: `${storage}/storage/v1/b/bkt/o/a.txt?$alt=json` }), [["read", "gs://bkt/a.txt"]])
    assert.deepStrictEqual(actions({ method: "GET", url: `${storage}/download/storage/v1/b/bkt/o/a.txt?generation=1&alt=media` }), [["object.read", "gs://bkt/a.txt"]])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/b/src/o/a.txt/rewriteTo/b/dst/o/b.txt`, body: {} }), [
      ["object.write", "gs://dst/b.txt"],
      ["object.read", "gs://src/a.txt"],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/all.txt/compose`, body: { sourceObjects: [{ name: "a.txt" }, { name: "b.txt" }] } }), [
      ["object.write", "gs://bkt/all.txt"],
      ["object.read", "gs://bkt/a.txt"],
      ["object.read", "gs://bkt/b.txt"],
    ])
    assert.deepStrictEqual(actions({ method: "GET", url: "https://aiplatform.googleapis.com/v1beta1/projects/p1/locations/us-central1/agents/a1/tasks/t1:download?alt=media" }), [
      ["object.read", "projects/p1/locations/us-central1/agents/a1/tasks/t1"],
    ])
  })

  it("object.write: gcloud's media, multipart and resumable uploads", () => {
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/upload/storage/v1/b/bkt/o?uploadType=media&name=cassettes%2Fa.yaml`, body: "data" }), [["object.write", "gs://bkt/cassettes/a.yaml"]])
    // A query value decodes as url.QueryUnescape does: + is a space, %2B a +.
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/upload/storage/v1/b/bkt/o?uploadType=media&name=a+b`, body: "data" }), [["object.write", "gs://bkt/a b"]])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/upload/storage/v1/b/bkt/o?uploadType=media&name=a%2Bb`, body: "data" }), [["object.write", "gs://bkt/a+b"]])
    const multipart = '--===1==\r\ncontent-type: application/json; charset=UTF-8\r\n\r\n{"name":"b.yaml","contentType":"text/yaml"}\r\n--===1==\r\ncontent-type: text/yaml\r\n\r\nk: v'
    assert.deepStrictEqual(
      actions({ method: "POST", url: `${storage}/upload/storage/v1/b/bkt/o?uploadType=multipart`, body: multipart, headers: { "content-type": 'multipart/related; boundary="===1=="' }, truncated: true }),
      [["object.write", "gs://bkt/b.yaml"]],
    )
    for (const path of ["/upload/storage/v1/b/bkt/o?uploadType=resumable", "/resumable/upload/storage/v1/b/bkt/o?uploadType=resumable"]) {
      assert.deepStrictEqual(actions({ method: "POST", url: `${storage}${path}`, body: { name: "big.bin" } }), [["object.write", "gs://bkt/big.bin"]])
    }
    const unnamed = classified({ method: "POST", url: `${storage}/upload/storage/v1/b/bkt/o?uploadType=media`, body: "data" })
    assert.deepStrictEqual([unnamed.actions[0]?.unknown, unnamed.findings], [["object"], [{ kind: "no-object-name" }]])
  })

  it("a multipart upload: the boundary from one Content-Type, the whole body parsed, and an unparsed one asks with no grant", () => {
    const part = (b: string, json: string, tail = `\r\n--${b}--\r\n`) => `--${b}\r\ncontent-type: application/json\r\n\r\n${json}\r\n--${b}\r\ncontent-type: text/plain\r\n\r\nk: v${tail}`
    const upload = `${storage}/upload/storage/v1/b/bkt/o?uploadType=multipart`
    const headers = { "content-type": "multipart/related; boundary=b1" }
    assert.deepStrictEqual(actions({ method: "POST", url: upload, body: part("b1", '{"name":"a.txt"}'), headers }), [["object.write", "gs://bkt/a.txt"]])
    assert.deepStrictEqual(actions({ method: "POST", url: upload, body: part("b1", '{"name":"a.txt"}', "\r\n--b1--"), headers }), [["object.write", "gs://bkt/a.txt"]])
    // With no uploadType, a multipart Content-Type is read as one.
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/upload/storage/v1/b/bkt/o`, body: part("b1", '{"name":"a.txt","acl":[]}'), headers }), [
      ["object.write", "gs://bkt/a.txt"],
      ["bucket.policy_write", "gs://bkt"],
    ])
    // A query name and a metadata name that differ write each.
    assert.deepStrictEqual(actions({ method: "POST", url: `${upload}&name=q.txt`, body: part("b1", '{"name":"a.txt"}'), headers }), [
      ["object.write", "gs://bkt/q.txt"],
      ["object.write", "gs://bkt/a.txt"],
    ])
    const unparsed: ReadonlyArray<Sent> = [
      { method: "POST", url: `${upload}&name=a.txt`, body: part("b1", '{"name":"a.txt"}'), headers: { "content-type": "multipart/related; boundary=b1", "Content-Type": "multipart/related; boundary=b2" } },
      { method: "POST", url: `${upload}&name=a.txt`, body: part("b1", '{"name":"a.txt"}'), headers: { "content-type": "multipart/related; boundary=b1, multipart/related; boundary=b2" } },
      { method: "POST", url: `${upload}&name=a.txt`, body: part("b1", '{"name":"a.txt"}'), headers: { "content-type": "multipart/related; boundary=b1; type=application/json" } },
      { method: "POST", url: `${upload}&name=a.txt`, body: `preamble\r\n${part("b1", '{"name":"a.txt"}')}`, headers },
      { method: "POST", url: `${upload}&name=a.txt`, body: part("b1", '{"name":"a.txt"}').replace("content-type: application/json", "content-type: text/plain\r\ncontent-type: application/json"), headers },
      { method: "POST", url: `${upload}&name=a.txt`, body: part("b1", '{"name":"a.txt"}', ""), headers },
      { method: "POST", url: `${upload}&name=a.txt`, body: part("b1", '{"name":"a.txt"}', `\r\n--b1\r\ncontent-type: application/json\r\n\r\n{"acl":[]}\r\n--b1--`), headers },
      { method: "POST", url: `${upload}&name=a.txt`, body: '--b1\r\ncontent-type: application/json\r\n\r\n{"name":"a.txt"}\r\n--b1x\r\n', headers, truncated: true },
    ]
    for (const sent of unparsed) {
      const out = classified(sent)
      assert.deepStrictEqual([out.actions.map((a) => [a.action, a.resource, a.unknown]), out.findings], [
        [
          ["object.write", undefined, ["object"]],
          ["bucket.policy_write", "gs://bkt", []],
        ],
        [{ kind: "body-not-json" }],
      ], JSON.stringify(sent))
      const write = out.actions[0]
      assert.isTrue(write !== undefined && Result.isFailure(gcpGrantScopeFor(gcpDefaultPolicy, { agentId: "a1", action: write, limit: { minutes: 10, uses: 1 } })))
    }
    // On Vertex AI the metadata of a media upload is read alike; one it cannot read asks.
    const rag = `${vertex}/ragCorpora/c1/ragFiles:upload`.replace("/v1/", "/upload/v1/")
    const vertexUnparsed = classified({ method: "POST", url: rag, body: part("b1", '{"ragFile":{}}', ""), headers })
    assert.deepStrictEqual([vertexUnparsed.actions.slice(1).map((a) => [a.action, a.unknown]), vertexUnparsed.findings], [[["object.read", ["bucket", "object"]]], [{ kind: "body-not-json" }]])
    assert.deepStrictEqual(actions({ method: "POST", url: rag, body: part("b1", '{"ragFile":{}}'), headers: { "Content-Type": "multipart/related; boundary=b1" } }), [
      ["write.other", "projects/p1/locations/us-central1/ragCorpora/c1/ragFiles"],
    ])
  })

  it("object.delete: a delete, a move's source, a recursive folder delete", () => {
    assert.deepStrictEqual(actions({ method: "DELETE", url: `${storage}/storage/v1/b/bkt/o/a.txt` }), [["object.delete", "gs://bkt/a.txt"]])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/a.txt/moveTo/o/b.txt` }), [
      ["object.write", "gs://bkt/b.txt"],
      ["object.delete", "gs://bkt/a.txt"],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/b/bkt/folders/tmp/deleteRecursive` }), [["object.delete", "gs://bkt/tmp"]])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/bulkRestore`, body: { matchGlobs: ["**"] } }), [["object.write", "gs://bkt/"]])
  })

  it("bucket.write, bucket.policy_write beside an ACL, bucket.export_write", () => {
    assert.deepStrictEqual(classified({ method: "POST", url: `${storage}/storage/v1/b?project=p1`, body: { name: "new-bkt" } }).actions.map((a) => [a.action, a.targets]), [
      ["bucket.write", { project: "p1", bucket: "new-bkt" }],
    ])
    const acl = classified({ method: "POST", url: `${storage}/upload/storage/v1/b/bkt/o?uploadType=media&name=a.txt&predefinedAcl=publicRead`, body: "x" })
    assert.deepStrictEqual([acl.actions.map((a) => a.action), acl.findings], [["object.write", "bucket.policy_write"], [{ kind: "public", where: "predefined ACL" }]])
    assert.deepStrictEqual(actions({ method: "PATCH", url: `${storage}/storage/v1/b/bkt`, body: { iamConfiguration: { publicAccessPrevention: "inherited" }, logging: { logBucket: "logs" } } }), [
      ["bucket.write", "gs://bkt"],
      ["bucket.policy_write", "gs://bkt"],
      ["bucket.export_write", "gs://bkt"],
    ])
    assert.deepStrictEqual(actions({ method: "PUT", url: `${storage}/storage/v1/b/bkt/iam`, body: { bindings: [{ role: "roles/storage.objectViewer", members: ["allUsers"] }] } }), [
      ["bucket.policy_write", "gs://bkt"],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/b/bkt/o/a.txt/acl`, body: { entity: "allUsers", role: "READER" } }), [["bucket.policy_write", "gs://bkt/a.txt"]])
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/b/bkt/notificationConfigs`, body: { topic: "//pubsub.googleapis.com/projects/p1/topics/t" } }), [
      ["bucket.export_write", "gs://bkt"],
    ])
  })

  it("storage.hmac_key_write, and an update that only deactivates the key", () => {
    assert.deepStrictEqual(actions({ method: "POST", url: `${storage}/storage/v1/projects/p1/hmacKeys?serviceAccountEmail=sa%40p1.iam.gserviceaccount.com` }), [["storage.hmac_key_write", "projects/p1/hmacKeys"]])
    assert.deepStrictEqual(actions({ method: "PUT", url: `${storage}/storage/v1/projects/p1/hmacKeys/GOOG1E`, body: { state: "ACTIVE" } }), [["storage.hmac_key_write", "projects/p1/hmacKeys/GOOG1E"]])
    assert.deepStrictEqual(actions({ method: "PUT", url: `${storage}/storage/v1/projects/p1/hmacKeys/GOOG1E`, body: { state: "INACTIVE", etag: "e" } }), [["write.other", "projects/p1/hmacKeys/GOOG1E"]])
  })

  it("the IAM actions", () => {
    const sa = "https://iam.googleapis.com/v1/projects/p1/serviceAccounts/agent@p1.iam.gserviceaccount.com"
    assert.deepStrictEqual(classified({ method: "POST", url: `${sa}/keys`, body: { privateKeyType: "TYPE_GOOGLE_CREDENTIALS_FILE" } }).actions.map((a) => [a.action, a.targets]), [
      ["iam.credential_write", { project: "p1", serviceAccount: "agent@p1.iam.gserviceaccount.com" }],
    ])
    assert.deepStrictEqual(actions({ method: "POST", url: `${sa}:signJwt`, body: { payload: "{}" } })[0]?.[0], "iam.credential_write")
    assert.deepStrictEqual(actions({ method: "DELETE", url: `${sa}/keys/k1` })[0]?.[0], "iam.credential_remove")
    assert.deepStrictEqual(actions({ method: "POST", url: `${sa}:setIamPolicy`, body: { policy: {} } })[0]?.[0], "iam.policy_grant")
    assert.deepStrictEqual(actions({ method: "POST", url: `${sa}:enable`, body: {} })[0]?.[0], "iam.principal_write")
    assert.deepStrictEqual(actions({ method: "POST", url: "https://iam.googleapis.com/v1/projects/p1/serviceAccounts", body: { accountId: "a" } })[0]?.[0], "iam.principal_write")
    assert.deepStrictEqual(actions({ method: "POST", url: "https://iam.googleapis.com/v1/projects/p1/roles", body: { roleId: "r" } })[0]?.[0], "iam.role_create")
    assert.deepStrictEqual(actions({ method: "PATCH", url: "https://iam.googleapis.com/v1/projects/p1/roles/r", body: {} })[0]?.[0], "iam.policy_grant")
    assert.deepStrictEqual(actions({ method: "DELETE", url: "https://iam.googleapis.com/v1/projects/p1/roles/r" })[0]?.[0], "iam.role_delete")
    assert.deepStrictEqual(actions({ method: "GET", url: "https://iam.googleapis.com/v1/projects/p1/locations/global/oauthClients/c1/credentials/k1" })[0]?.[0], "iam.credential_read")
    assert.deepStrictEqual(actions({ method: "POST", url: "https://iam.googleapis.com/v1/projects/p1/locations/global/workloadIdentityPools?workloadIdentityPoolId=gh", body: {} })[0]?.[0], "iam.federation_write")
    assert.deepStrictEqual(actions({ method: "DELETE", url: "https://iam.googleapis.com/v1/projects/p1/locations/global/workloadIdentityPools/gh" })[0]?.[0], "iam.federation_remove")
  })

  it("the Resource Manager actions, at v1 and v3", () => {
    const crm = "https://cloudresourcemanager.googleapis.com"
    for (const v of ["v1", "v3"]) assert.deepStrictEqual(actions({ method: "POST", url: `${crm}/${v}/projects/p1:setIamPolicy`, body: { policy: {} } }), [["iam.policy_grant", "projects/p1"]])
    assert.deepStrictEqual(actions({ method: "POST", url: `${crm}/v3/folders/12:setIamPolicy`, body: { policy: {} } })[0]?.[0], "iam.policy_grant")
    assert.deepStrictEqual(actions({ method: "POST", url: `${crm}/v3/projects`, body: { projectId: "p2" } })[0]?.[0], "project.write")
    assert.deepStrictEqual(actions({ method: "POST", url: `${crm}/v1/projects/p1:setOrgPolicy`, body: {} })[0]?.[0], "project.org_policy_write")
    assert.deepStrictEqual(actions({ method: "DELETE", url: `${crm}/v3/projects/p1` })[0]?.[0], "project.delete")
    assert.deepStrictEqual(actions({ method: "DELETE", url: `${crm}/v1/projects/p1` })[0]?.[0], "project.delete")
  })

  it("Speech-to-Text v2: global, multi-region and regional hosts, recognize, batchRecognize, operations reads and recognizer/config writes", () => {
    const speechGlobal = "https://speech.googleapis.com/v2/projects/p1/locations/global"
    const speechUS = "https://us-speech.googleapis.com/v2/projects/p1/locations/us"
    const speechEU = "https://eu-speech.googleapis.com/v2/projects/p1/locations/eu"
    const speechRegional = "https://us-central1-speech.googleapis.com/v2/projects/p1/locations/us-central1"

    // Inline :recognize on global, us, eu, and regional endpoints.
    for (const [base, location] of [
      [speechGlobal, "global"],
      [speechUS, "us"],
      [speechEU, "eu"],
      [speechRegional, "us-central1"],
    ] as const) {
      const out = classified({
        method: "POST",
        url: `${base}/recognizers/_:recognize`,
        body: { config: { autoDecodingConfig: {} }, content: "UklGRg==" },
      })
      assert.strictEqual(out.document, "speech.v2")
      assert.strictEqual(out.method, "speech.projects.locations.recognizers.recognize")
      assert.deepStrictEqual(
        out.actions.map((a) => [a.action, a.targets, a.resource]),
        [["speech.recognize", { project: "p1", location }, `projects/p1/locations/${location}/recognizers/_`]],
      )
    }

    // Location mismatch, malformed/duplicate-key JSON, bad encodings, and projects/- on Speech v2.
    assert.strictEqual(refused({ method: "POST", url: "https://us-speech.googleapis.com/v2/projects/p1/locations/eu/recognizers/_:recognize", body: {} }), "location")
    assert.strictEqual(refused({ method: "POST", url: "https://us-central1-speech.googleapis.com/v2/projects/p1/locations/us/recognizers/_:recognize", body: {} }), "location")
    assert.strictEqual(refused({ method: "POST", url: "https://x-speech.googleapis.com/v2/projects/p1/locations/us/recognizers/_:recognize", body: {} }), "host")
    assert.strictEqual(refused({ method: "POST", url: `${speechUS}/recognizers/_%3Arecognize`, body: {} }), "bad-encoding")
    assert.strictEqual(refused({ method: "POST", url: `${speechUS}/recognizers/a%2Fb:recognize`, body: {} }), "bad-encoding")
    const dashProject = classified({ method: "POST", url: "https://us-speech.googleapis.com/v2/projects/-/locations/us/recognizers/_:recognize", body: { content: "UklGRg==" } })
    assert.deepStrictEqual(dashProject.actions[0]?.unknown, ["project"])
    for (const badBody of ["{not-json", '{"uri":"gs://a/b","uri":"gs://c/d"}', '{"recognition_output_config":{},"recognitionOutputConfig":{}}']) {
      const badRec = classified({ method: "POST", url: `${speechUS}/recognizers/_:recognize`, body: badBody })
      assert.deepStrictEqual(badRec.findings, [{ kind: "body-not-json" }], badBody)
      assert.deepStrictEqual(
        badRec.actions.map((a) => [a.action, a.unknown]),
        [
          ["speech.recognize", []],
          ["object.read", ["bucket", "object"]],
        ],
        badBody,
      )
      const badBatch = classified({ method: "POST", url: `${speechUS}/recognizers/_:batchRecognize`, body: badBody })
      assert.deepStrictEqual(badBatch.findings, [{ kind: "body-not-json" }], badBody)
      assert.deepStrictEqual(
        badBatch.actions.map((a) => [a.action, a.unknown]),
        [
          ["speech.recognize", []],
          ["object.read", ["bucket", "object"]],
          ["object.write", ["bucket", "object"]],
        ],
        badBody,
      )
    }

    // :recognize reading from Cloud Storage adds object.read.
    assert.deepStrictEqual(
      actions({
        method: "POST",
        url: `${speechUS}/recognizers/my-rec:recognize`,
        body: { config: { autoDecodingConfig: {} }, uri: "gs://audio-in/clip.wav" },
      }),
      [
        ["speech.recognize", "projects/p1/locations/us/recognizers/my-rec"],
        ["object.read", "gs://audio-in/clip.wav"],
      ],
    )

    // :batchRecognize reading gs:// files and writing to gcsOutputConfig (camelCase and snake_case).
    const batch = classified({
      method: "POST",
      url: `${speechEU}/recognizers/_:batchRecognize`,
      body: {
        files: [{ uri: "gs://audio-in/a.wav" }, { uri: "gs://audio-in/b.wav" }],
        recognition_output_config: { gcs_output_config: { uri: "gs://audio-out/transcripts" } },
      },
    })
    assert.deepStrictEqual(
      batch.actions.map((a) => [a.action, a.resource, a.resourceSet]),
      [
        ["speech.recognize", "projects/p1/locations/eu/recognizers/_", undefined],
        ["object.read", "gs://audio-in/a.wav", undefined],
        ["object.read", "gs://audio-in/b.wav", undefined],
        ["object.write", "gs://audio-out/transcripts", true],
      ],
    )

    // Truncated :recognize / :batchRecognize bodies fail closed with unknown storage actions.
    const cutRecognize = classified({
      method: "POST",
      url: `${speechUS}/recognizers/_:recognize`,
      body: '{"content":"AAAA',
      truncated: true,
    })
    assert.deepStrictEqual(cutRecognize.findings, [{ kind: "body-not-read" }])
    assert.deepStrictEqual(
      cutRecognize.actions.map((a) => [a.action, a.unknown]),
      [
        ["speech.recognize", []],
        ["object.read", ["bucket", "object"]],
      ],
    )

    const cutBatch = classified({
      method: "POST",
      url: `${speechUS}/recognizers/_:batchRecognize`,
      body: '{"files":[',
      truncated: true,
    })
    assert.deepStrictEqual(cutBatch.findings, [{ kind: "body-not-read" }])
    assert.deepStrictEqual(
      cutBatch.actions.map((a) => [a.action, a.unknown]),
      [
        ["speech.recognize", []],
        ["object.read", ["bucket", "object"]],
        ["object.write", ["bucket", "object"]],
      ],
    )

    // Long-running operations and metadata reads classify as read.
    for (const url of [
      `${speechUS}/operations/op-123`,
      `${speechUS}/operations`,
      `${speechUS}/recognizers`,
      `${speechUS}/recognizers/my-rec`,
      `${speechUS}/config`,
      `${speechUS}/customClasses`,
      `${speechUS}/phraseSets`,
      "https://speech.googleapis.com/v2/projects/p1/locations",
      `${speechUS}`,
    ]) {
      assert.strictEqual(actions({ method: "GET", url })[0]?.[0], "read", url)
    }

    // Recognizer, customClass, phraseSet CRUD and location config updates classify as speech.write.
    for (const [method, url, body] of [
      ["POST", `${speechUS}/recognizers?recognizerId=r1`, { model: "chirp_2" }],
      ["PATCH", `${speechUS}/recognizers/r1`, { displayName: "Updated" }],
      ["DELETE", `${speechUS}/recognizers/r1`, undefined],
      ["POST", `${speechUS}/recognizers/r1:undelete`, {}],
      ["PATCH", `${speechUS}/config`, { kmsKeyName: "projects/p1/locations/us/keyRings/kr/cryptoKeys/k" }],
      ["POST", `${speechUS}/customClasses?customClassId=cc1`, { items: [{ value: "scro" }] }],
      ["PATCH", `${speechUS}/customClasses/cc1`, {}],
      ["DELETE", `${speechUS}/customClasses/cc1`, undefined],
      ["POST", `${speechUS}/customClasses/cc1:undelete`, {}],
      ["POST", `${speechUS}/phraseSets?phraseSetId=ps1`, { phrases: [{ value: "scro" }] }],
      ["PATCH", `${speechUS}/phraseSets/ps1`, {}],
      ["DELETE", `${speechUS}/phraseSets/ps1`, undefined],
      ["POST", `${speechUS}/phraseSets/ps1:undelete`, {}],
    ] as const) {
      assert.strictEqual(actions({ method, url, ...(body === undefined ? {} : { body }) })[0]?.[0], "speech.write", `${method} ${url}`)
    }
  })

  it("write.other names its method; a GET that writes is a write", () => {
    const out = classified({ method: "POST", url: `${vertex}/endpoints`, body: { displayName: "e" } })
    assert.deepStrictEqual(out.actions.map((a) => [a.action, a.operation]), [["write.other", "aiplatform.projects.locations.endpoints.create"]])
    assert.deepStrictEqual(actions({ method: "GET", url: `${vertex}/datasets/d1/datasetVersions/v1:restore` })[0]?.[0], "write.other")
  })

  it("covers every action of the table", () => {
    const seen = new Set<string>()
    const requests: ReadonlyArray<Sent> = [
      { method: "GET", url: `${vertex}/endpoints` },
      { method: "POST", url: `${vertex}/publishers/google/models/m:generateContent`, body: { contents: [{ parts: [{ fileData: { fileUri: "gs://a/b" } }] }], outputUri: "gs://c/d" } },
      { method: "POST", url: `${vertex}/featureOnlineStores/s1/featureViews/v1:fetchFeatureValues`, body: {} },
      { method: "POST", url: `${vertex}/cachedContents`, body: {} },
      { method: "POST", url: `${vertex}/customJobs`, body: { jobSpec: { serviceAccount: "s@p1.iam.gserviceaccount.com" } } },
      { method: "POST", url: `${vertex}/endpoints/e1:deployModel`, body: {} },
      { method: "POST", url: `${vertexBeta}/notebookRuntimes/r1:generateAccessToken`, body: {} },
      { method: "POST", url: "https://us-speech.googleapis.com/v2/projects/p1/locations/us/recognizers/_:recognize", body: { content: "UklGRg==" } },
      { method: "PATCH", url: "https://us-speech.googleapis.com/v2/projects/p1/locations/us/config", body: {} },
      { method: "POST", url: `${vertexBeta}/endpoints/e1:setIamPolicy`, body: {} },
      { method: "DELETE", url: `${storage}/storage/v1/b/bkt/o/a` },
      { method: "DELETE", url: `${storage}/storage/v1/b/bkt` },
      { method: "PUT", url: `${storage}/storage/v1/b/bkt/iam`, body: {} },
      { method: "POST", url: `${storage}/storage/v1/b/bkt/notificationConfigs`, body: {} },
      { method: "POST", url: `${storage}/storage/v1/projects/p1/hmacKeys` },
      { method: "POST", url: "https://iam.googleapis.com/v1/projects/p1/serviceAccounts/s:signBlob", body: {} },
      { method: "GET", url: "https://iam.googleapis.com/v1/projects/p1/locations/global/oauthClients/c/credentials" },
      { method: "POST", url: "https://iam.googleapis.com/v1/projects/p1/serviceAccounts/s/keys/k:disable", body: {} },
      { method: "POST", url: "https://cloudresourcemanager.googleapis.com/v3/projects/p1:setIamPolicy", body: {} },
      { method: "POST", url: "https://iam.googleapis.com/v1/organizations/o/roles", body: {} },
      { method: "DELETE", url: "https://iam.googleapis.com/v1/organizations/o/roles/r" },
      { method: "DELETE", url: "https://iam.googleapis.com/v1/projects/p1/serviceAccounts/s" },
      { method: "POST", url: "https://iam.googleapis.com/v1/locations/global/workforcePools", body: {} },
      { method: "DELETE", url: "https://iam.googleapis.com/v1/locations/global/workforcePools/w" },
      { method: "POST", url: "https://cloudresourcemanager.googleapis.com/v3/tagBindings", body: {} },
      { method: "POST", url: "https://cloudresourcemanager.googleapis.com/v1/organizations/o:clearOrgPolicy", body: {} },
      { method: "DELETE", url: "https://cloudresourcemanager.googleapis.com/v3/folders/f" },
      { method: "POST", url: `${vertex}/endpoints`, body: {} },
    ]
    for (const r of requests) for (const a of classified(r).actions) seen.add(a.action)
    assert.deepStrictEqual(gcpActionNames.filter((a) => !seen.has(a)), [])
  })
})
