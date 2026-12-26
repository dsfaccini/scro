/**
 * The trimmed discovery documents the Google Cloud gate reads
 * (`docs/design/google-cloud.md` §4.1). `scripts/generate-gcp-models.ts`
 * writes them to `models.gen.ts` from the vendored copies in `vendor/gcp/`,
 * each at its document's `revision`.
 */

/** An API of the Google host table, by its discovery name. */
export type GcpApi = "aiplatform" | "speech" | "storage" | "iam" | "cloudresourcemanager"

/** The discovery documents the gate vendors, `{api}.{version}`, in the order the generator writes them. */
export const gcpDocumentNames = [
  "aiplatform.v1",
  "aiplatform.v1beta1",
  "speech.v2",
  "storage.v1",
  "iam.v1",
  "cloudresourcemanager.v1",
  "cloudresourcemanager.v3",
] as const
export type GcpDocumentName = (typeof gcpDocumentNames)[number]

/** Where else a method is served than its template: a media upload or download path. */
export interface GcpMediaPath {
  /** `upload` and `resumable` start an upload; `download` reads the object's data. */
  readonly kind: "upload" | "resumable" | "download"
  readonly template: string
}

export interface GcpMethod {
  /** The discovery method id, such as `aiplatform.projects.locations.publishers.models.generateContent`. */
  readonly id: string
  readonly httpMethod: string
  /**
   * Google's path template from the host's root: `/` and the service path,
   * then the method's `flatPath`, or its `path` where the document has no
   * `flatPath` (Storage). `{name}` is one segment, `:verb` the custom verb.
   */
  readonly template: string
  readonly media?: ReadonlyArray<GcpMediaPath>
  /** The request schema's top-level members; absent: the method takes no body. */
  readonly requestMembers?: ReadonlyArray<string>
  /** The request schema reaches a member named `serviceAccount`, `serviceAccountEmail` or `customServiceAccount`. */
  readonly serviceAccountMembers?: true
  /** Each credential marker the response schema holds at any depth, as `{schema}.{member}` (`responseMarkers`). */
  readonly responseMarkers?: ReadonlyArray<string>
}

export interface GcpDocument {
  readonly name: GcpDocumentName
  readonly api: GcpApi
  readonly version: string
  /** The document's `revision`: the pin. */
  readonly revision: string
  readonly methods: ReadonlyArray<GcpMethod>
}

/** The member names in a response that mark a credential the answer hands out. */
export const responseMarkers = ["privateKeyData", "secret", "clientSecret", "securityToken", "accessToken", "signedJwt"] as const

/** The request member names that name a service account a method runs as. */
export const serviceAccountMembers = ["serviceAccount", "serviceAccountEmail", "customServiceAccount"] as const
