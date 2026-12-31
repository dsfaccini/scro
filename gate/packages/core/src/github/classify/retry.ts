/** The GitHub `retryRequest`: a git push's (`git.ts`) or a secret write's (`secret-retry.ts`), else `undefined`. */
import type { AuthorizeRequest } from "../../authorize-request"
import type { RetryRequest } from "../../gate-module"
import { pushRetryRequest } from "./git"
import { secretRetryRequest } from "./secret-retry"

export const githubRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined =>
  pushRetryRequest(call) ?? secretRetryRequest(call)
