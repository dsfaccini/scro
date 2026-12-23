/**
 * The trimmed service models the AWS gate reads (`gate/docs/design/aws-gate.md`
 * §3, "Model data"). `scripts/generate-aws-models.ts` writes them to
 * `models.gen.ts` from botocore's `service-2.json` at the pinned version and
 * the vendored service reference.
 */

export type ServiceModelName =
  | "iam"
  | "sts"
  | "bedrock"
  | "bedrock-runtime"
  | "secretsmanager"
  | "ssm"
  | "ec2"
  | "servicequotas"
  | "s3"

export const serviceModelNames: ReadonlyArray<ServiceModelName> = [
  "iam",
  "sts",
  "bedrock",
  "bedrock-runtime",
  "secretsmanager",
  "ssm",
  "ec2",
  "servicequotas",
  "s3",
]

/** The service reference's access levels, from each action's `Annotations.Properties`. */
export type AccessLevel = "List" | "Read" | "Write" | "Permissions management" | "Tagging"

export interface AwsMemberRef {
  readonly shape: string
  readonly location?: string
  readonly locationName?: string
  readonly queryName?: string
  readonly idempotencyToken?: true
  readonly flattened?: true
  readonly xmlAttribute?: true
  readonly xmlNamespace?: string
  readonly streaming?: true
  readonly eventpayload?: true
  readonly hostLabel?: true
  readonly jsonvalue?: true
  readonly deprecated?: true
}

export interface AwsShape {
  readonly type: string
  readonly members?: Readonly<Record<string, AwsMemberRef>>
  readonly required?: ReadonlyArray<string>
  readonly member?: AwsMemberRef
  readonly key?: AwsMemberRef
  readonly value?: AwsMemberRef
  readonly payload?: string
  readonly sensitive?: true
  readonly document?: true
  readonly union?: true
  readonly flattened?: true
  readonly event?: true
  readonly eventstream?: true
  readonly streaming?: true
  readonly locationName?: string
  readonly xmlNamespace?: string
}

/**
 * The `sensitive` occurrences under an input or output: per sensitive shape,
 * the member paths from the root, `[]` for a list member, `{}` for a map value
 * and `{key}` for a map key. The walk stops at a sensitive shape.
 */
export type SensitiveMembers = Readonly<Record<string, ReadonlyArray<string>>>

export interface AwsOperation {
  readonly name: string
  readonly http: { readonly method: string; readonly requestUri: string; readonly responseCode?: number }
  readonly input?: { readonly shape: string; readonly locationName?: string; readonly xmlNamespace?: string }
  readonly authtype?: string
  readonly hostPrefix?: string
  readonly deprecated?: true
  /** The service reference's authorized actions, `service:Action`; empty when it lists none. */
  readonly iamActions: ReadonlyArray<string>
  /** An authorized action is `iam:PassRole`. */
  readonly passRole: boolean
  readonly sensitive: { readonly input: SensitiveMembers; readonly output: SensitiveMembers }
}

export interface AwsServiceModel {
  readonly serviceModel: ServiceModelName
  readonly apiVersion: string
  readonly protocols: ReadonlyArray<string>
  readonly jsonVersion?: string
  readonly targetPrefix?: string
  readonly signingName: string
  readonly xmlNamespace?: string
  readonly globalEndpoint?: string
  /** The access level of each IAM action an operation names. */
  readonly accessLevels: Readonly<Record<string, AccessLevel>>
  readonly operations: ReadonlyArray<AwsOperation>
  /** Every shape an operation's input reaches. */
  readonly shapes: Readonly<Record<string, AwsShape>>
}

/** Each input member under `shape`, depth first, with its path and the member reference. */
export const inputMembers = (
  model: AwsServiceModel,
  shape: string,
): ReadonlyArray<{ readonly path: string; readonly name: string; readonly ref: AwsMemberRef }> => {
  const out: Array<{ path: string; name: string; ref: AwsMemberRef }> = []
  const walk = (name: string, path: string, seen: ReadonlySet<string>): void => {
    const s = model.shapes[name]
    if (s === undefined || seen.has(name)) return
    const next = new Set(seen).add(name)
    if (s.members !== undefined) {
      for (const [member, ref] of Object.entries(s.members)) {
        const p = path === "" ? member : `${path}.${member}`
        out.push({ path: p, name: member, ref })
        walk(ref.shape, p, next)
      }
    }
    if (s.member !== undefined) walk(s.member.shape, `${path}[]`, next)
    if (s.value !== undefined) walk(s.value.shape, `${path}{}`, next)
  }
  walk(shape, "", new Set())
  return out
}
