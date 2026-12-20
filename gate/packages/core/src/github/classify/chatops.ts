/**
 * The chatops commands (D25, D68) the classifier checks comment bodies against.
 * The authorizer provides the policy's `chatops`; without it the classifier
 * uses `defaultChatops`.
 */
import { Context } from "effect"
import { type ChatopsCommand, defaultChatops } from "../policy"

export const ChatopsCommands = Context.Reference<ReadonlyArray<ChatopsCommand>>(
  "@scro/core/classify/ChatopsCommands",
  { defaultValue: () => defaultChatops },
)
