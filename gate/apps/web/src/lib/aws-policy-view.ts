import { awsPolicyRules, type AwsRule, secretSuffixWarning } from "@scro/core/aws"
import { type ActionLoophole, ruleLoopholesWith } from "./policy-view"

/** An AWS rule's loophole warnings: an `allow`'s, per action, and an `ask`'s or `deny`'s on a secret named with AWS's suffix. */
export const awsRuleLoopholes = (rule: AwsRule): ReadonlyArray<ActionLoophole> => {
  const suffix = secretSuffixWarning(rule)
  return [...ruleLoopholesWith(awsPolicyRules, rule), ...(suffix === undefined ? [] : [{ action: rule.action, loophole: suffix }])]
}
