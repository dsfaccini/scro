/**
 * Why a protocol reader refused a call (`gate/docs/design/aws-gate.md` §3,
 * "Parser spec"): the `Unclassified` code of the rule that fired. A message
 * names the rule and the member or header, never a value, so no body content
 * reaches a deny.
 */
export type ReadCode =
  /** `signing` is null, or names a service model the gate does not vendor. */
  | "no-service-model"
  /** Not `https://{host}{path}`, a fragment, or a host the reader cannot place. */
  | "bad-url"
  /** `X-Amz-Signature` or another query authentication parameter (`scro.md` §5). */
  | "query-authentication"
  /** A query string on a query or json host. */
  | "query-string"
  /** A `content-encoding` the reader would have to decode: never gunzipped. */
  | "content-encoding"
  /** Not the protocol's content type. */
  | "content-type"
  /** `x-amz-target` off a json row, or missing or wrong on one. */
  | "x-amz-target"
  /** A wire protocol, header or encoding the reader does not support (e.g. Smithy RPC v2 CBOR, `smithy-protocol`, `x-amzn-*` outside declared headers). */
  | "unsupported-protocol"
  /** A header key that is not a lowercase HTTP token, or a header value outside printable ASCII or with outer whitespace. */
  | "bad-header"
  /** The body is cut at 64 KiB and holds what the reader needs. */
  | "body-truncated"
  /** A bad `%`, a raw `+` in a URL, invalid UTF-8, or a path the proxy refuses too. */
  | "bad-encoding"
  /** A name taken twice: form parameter, JSON key, XML element, query key. */
  | "repeated-name"
  /** A name that matches a member only in another case. */
  | "case-variant"
  /** A name the operation's input shape lacks. */
  | "unknown-member"
  /** A value that does not fit its member's shape. */
  | "bad-value"
  /** A required member missing or empty. */
  | "missing-member"
  /** An operation the vendored model does not name. */
  | "unknown-operation"
  /** `Version=` other than the model's `apiVersion`. */
  | "version-mismatch"
  /** No rest-json route, or more than one, matches. */
  | "no-route"
  /** A body on an operation that takes none. */
  | "unexpected-body"
  /** An event stream input, which the reader does not frame. */
  | "event-stream"
  /** XML outside the strict reader's grammar. */
  | "bad-xml"
  /** An S3 bucket name with a suffix S3 reserves for access points and other bucket types. */
  | "reserved-bucket"
  /** No S3 operation, or more than one, matches. */
  | "no-s3-operation"

export class Refusal {
  readonly _tag = "Refusal"
  constructor(
    readonly code: ReadCode,
    readonly message: string,
  ) {}
}

/** Throws the refusal; the reader's entry point catches it and returns it as `Unclassified`. */
export const refuse = (code: ReadCode, message: string): never => {
  throw new Refusal(code, message)
}
