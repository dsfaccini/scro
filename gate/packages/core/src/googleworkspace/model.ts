/**
 * The trimmed discovery documents the Google Workspace gate reads.
 * `scripts/generate-googleworkspace-models.ts` writes them to
 * `models.gen.ts` from the vendored copies in `vendor/googleworkspace/`, each
 * at its document's `revision`.
 */

/** The discovery documents the gate vendors, `{api}.{version}`, in the order the generator writes them. */
export const workspaceDocumentNames = ["gmail.v1", "drive.v3", "calendar.v3"] as const
export type WorkspaceDocumentName = (typeof workspaceDocumentNames)[number]

/** An upload path of a method: `upload` takes the whole upload in one request, `resumable` starts a session. */
export interface WorkspaceUploadPath {
  readonly kind: "upload" | "resumable"
  readonly template: string
}

export interface WorkspaceMethod {
  /** The discovery method id, such as `gmail.users.messages.send`. */
  readonly id: string
  readonly httpMethod: string
  /** Google's path template from the host's root; `{name}` is one segment, `:verb` the custom verb. */
  readonly template: string
  readonly uploads?: ReadonlyArray<WorkspaceUploadPath>
  /** The request schema; absent: the method takes no body. */
  readonly request?: string
  /** Each credential marker the response schema holds at any depth, as `{schema}.{member}` (`responseMarkers`). */
  readonly responseMarkers?: ReadonlyArray<string>
}

export interface WorkspaceDocument {
  readonly name: WorkspaceDocumentName
  readonly host: string
  /** The document's `revision`: the pin. */
  readonly revision: string
  readonly methods: ReadonlyArray<WorkspaceMethod>
}

/** The member names in a response that mark a credential the answer hands out. */
export const responseMarkers = ["jwt", "password", "pkcs12", "encryptedKeyPassword", "privateKey", "accessToken", "secret"] as const
