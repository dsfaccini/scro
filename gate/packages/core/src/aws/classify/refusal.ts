/**
 * Why the classifier refused a call it read (`gate/docs/design/aws-gate.md`
 * §3): the `Unclassified` code of the rule that fired, beside the protocol
 * readers' codes. A message names the member, never its value.
 */
export type ClassifyCode =
  /** A value starting `arn:` without the six parts of an ARN. */
  | "bad-arn"
  /** An ARN outside the `aws` partition. */
  | "arn-partition"
  /** An ARN whose service or resource type does not fit its member. */
  | "arn-service"
  /** A runtime `s3Location` or an S3 URI that is not `s3://{bucket}/{key}`, or names a reserved bucket. */
  | "bad-s3-uri"
  /** A copy or rename source that is not `{bucket}/{key}`: an access point ARN, a bad `%`, another bucket. */
  | "bad-copy-source"
  /** A path or history read under `/aws/reference/`, which the gate does not guess at. */
  | "reference-path"
  /** A `/aws/reference/secretsmanager/` name that is neither a secret name nor a secret ARN. */
  | "bad-secret-reference"
  /** A `ParameterFilters` entry the classifier cannot write as canonical JSON, so a grant could not compare it. */
  | "bad-filter"
  /** More actions than the classifier lists for one call. */
  | "too-many-targets"
  /** An operation `operation-actions.ts` does not decide. */
  | "undecided-operation"

export class ClassifyRefusal {
  readonly _tag = "ClassifyRefusal"
  constructor(
    readonly code: ClassifyCode,
    readonly message: string,
  ) {}
}
