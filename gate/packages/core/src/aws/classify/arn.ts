/**
 * ARN parsing for the AWS gate's targets (`gate/docs/design/aws-gate.md` §3,
 * "Targets, ARNs and accounts"): `arn:{partition}:{service}:{region}:{account}:{resource}`.
 */

export interface Arn {
  readonly partition: string
  readonly service: string
  readonly region: string
  readonly account: string
  readonly resource: string
}

/** The six parts of an ARN, or `undefined` when the text is not one. The resource may hold `:` and `/`. */
export const parseArn = (text: string): Arn | undefined => {
  if (!text.startsWith("arn:")) return undefined
  const parts = text.split(":")
  const [, partition, service, region, account] = parts
  const resource = parts.slice(5).join(":")
  if (partition === undefined || service === undefined || region === undefined || account === undefined) return undefined
  if (parts.length < 6 || partition === "" || service === "" || resource === "") return undefined
  return { partition, service, region, account, resource }
}

/** A twelve-digit AWS account id. */
export const isAccountId = (text: string): boolean => /^[0-9]{12}$/.test(text)

/** An AWS Organizations id (`o-…`) in an ARN's account segment. */
export const isOrganizationId = (text: string): boolean => /^o-[a-z0-9]+$/.test(text)
