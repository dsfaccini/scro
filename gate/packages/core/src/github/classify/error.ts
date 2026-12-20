import { Schema } from "effect"

/**
 * The classifier could not classify a request confidently, so the request is
 * denied (fail closed). `code` names the rule that fired; `message` is shown to
 * the agent in the deny body. Neither carries request body content, which can
 * hold a secret.
 */
export class ClassifyError extends Schema.TaggedError<ClassifyError>()("ClassifyError", {
  code: Schema.String,
  message: Schema.String,
}) {}

export const denied = (code: string, message: string): ClassifyError =>
  new ClassifyError({ code, message })
