/**
 * Pure AWS Bedrock entity normalization for composable scopes (`#69` Part 2).
 *
 * Cross-region inference profile prefixes are case-sensitive, AWS-defined
 * geographic routing prefixes. Verified against AWS Bedrock documentation:
 * `global.`, `us.`, `eu.`, `apac.`, `jp.`, `au.`, `ca.` (Canada CRIS:
 * `ca-central-1` / `ca-west-1`), and `us-gov.`.
 *
 * Fail closed: no trimming, no case-folding, no leading-`*` glob, no double
 * prefix stripping, and strict ARN resource-type inspection so opaque
 * `application-inference-profile/*`, `custom-model/*`, `provisioned-model/*`,
 * `imported-model/*`, and `prompt-router/*` ARNs always yield `undefined`.
 */
import type { AwsActionName } from "./actions"
import { parseArn } from "./classify/arn"

/** Case-sensitive AWS Bedrock cross-region inference profile routing prefixes. */
export const bedrockCrisPrefixes = ["global.", "us.", "eu.", "apac.", "jp.", "au.", "ca.", "us-gov."] as const

/** Anchored foundation model id: `<provider>.<model-id>`. */
const foundationModelPattern = /^[a-z0-9-]+\.[a-z0-9._:-]+$/

/** Anchored Bedrock ARN resource shapes allowed to map to a base model id. */
const profileArnResourcePattern = /^inference-profile\/([^/]+)$/
const foundationArnResourcePattern = /^foundation-model\/([^/]+)$/

const startsWithCrisPrefix = (id: string): boolean => bedrockCrisPrefixes.some((prefix) => id.startsWith(prefix))

const stripSingleCrisPrefix = (id: string): string | undefined => {
  const prefix = bedrockCrisPrefixes.find((p) => id.startsWith(p))
  if (prefix === undefined) return undefined
  const rest = id.slice(prefix.length)
  if (!foundationModelPattern.test(rest) || startsWithCrisPrefix(rest)) return undefined
  return rest
}

/**
 * Returns the verified Bedrock base foundation model id for `modelId` (a plain
 * model/profile id or a Bedrock ARN), or `undefined` when it cannot be proven
 * from the identifier alone.
 */
export const bedrockBaseModel = (modelId: string): string | undefined => {
  if (modelId === "" || modelId !== modelId.trim()) return undefined
  if (modelId.startsWith("arn:")) {
    const parsed = parseArn(modelId)
    if (parsed === undefined || parsed.partition !== "aws" || parsed.service !== "bedrock") return undefined
    const profileMatch = profileArnResourcePattern.exec(parsed.resource)
    if (profileMatch?.[1] !== undefined) {
      return stripSingleCrisPrefix(profileMatch[1])
    }
    const foundationMatch = foundationArnResourcePattern.exec(parsed.resource)
    if (foundationMatch?.[1] !== undefined) {
      const id = foundationMatch[1]
      return foundationModelPattern.test(id) && !startsWithCrisPrefix(id) ? id : undefined
    }
    return undefined
  }
  if (startsWithCrisPrefix(modelId)) {
    return stripSingleCrisPrefix(modelId)
  }
  return foundationModelPattern.test(modelId) ? modelId : undefined
}

/**
 * Extracts the verified base model id from a classified or signed model target.
 * Always inspects `target.arn` when present (because `nameFromArn` strips the
 * ARN resource-type prefix), failing closed without falling back to `name`.
 */
export const bedrockTargetBaseModel = (
  target: { readonly name: string; readonly arn?: string } | undefined,
): string | undefined => {
  if (target === undefined) return undefined
  return target.arn !== undefined ? bedrockBaseModel(target.arn) : bedrockBaseModel(target.name)
}

/** Whether `action` supports composable Bedrock multi-axis scopes. */
export const isBedrockComposableAction = (action: AwsActionName): boolean =>
  action === "bedrock.invoke" || action === "bedrock.async_invoke"
