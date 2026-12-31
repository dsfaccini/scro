/** The Azure gate module's entry point, `@scro/core/azure`. */
export * from "./actions"
export {
  type AzureAction,
  type AzureClassification,
  type AzureFinding,
  type AzureTargetKind,
  azureTargetKinds,
  type AzureTargets,
  classifyAzureCall,
} from "./classify"
export * from "./grant"
export * from "./intent"
export * from "./lookup"
export * from "./policy"
export * from "./policy-diff"
export * from "./present"
export * from "./proposal"
export * from "./recheck"
export { azureArmHost } from "./read"
export * from "./scope-axes"
export * from "./stop-asking"
export { readPosts } from "./operations"
export { azureReachChips, azureReachWords } from "./reach-words"
