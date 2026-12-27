/** Rule lines the person writes in a flag or in a batch file. */
import { Effect } from "effect"
import { UsageError } from "../operations"
import { parseRule } from "./wire"

/** The rules `texts` write as the vault page does, `METHODS host/path`; `flag` names where they came from in a refusal. */
export const rules = (flag: string, texts: ReadonlyArray<string>) =>
  Effect.forEach(texts, (text) => {
    const rule = parseRule(text)
    return rule === undefined ||
      rule.methods.some((m) => m !== "*" && !/^[A-Z]+$/.test(m)) ||
      (rule.methods.includes("*") && rule.methods.length > 1)
      ? Effect.fail(
          new UsageError({
            message: `${flag} takes a rule as the vault page writes one, METHODS host/path, such as "POST api.cloudflare.com/client/v4/accounts/*/cfd_tunnel/*/token"; got ${JSON.stringify(text)}`,
          }),
        )
      : Effect.succeed(rule)
  })
