/**
 * Which action each discovery method lands in (`docs/design/google-cloud.md`
 * §4.3): the rows, each a list of method id patterns, then the generic verb
 * rule for every method no row names. A method is decided by its id, never
 * by its HTTP method. A method no row names whose verb, its id's last
 * segment, is on neither verb list is undecided, and `decisions.test.ts`
 * fails until someone decides it.
 *
 * The classifier refines a few rows per request (`classify.ts`): a Storage
 * `objects.get` of the object's data is `object.read`, a copy adds its source,
 * and so on.
 */
import type { GcpActionName } from "./actions"

/** The rows: every method id one pattern matches lands in the action. Rows never overlap (`decisions.test.ts`). */
export const methodRows: ReadonlyArray<readonly [GcpActionName, ReadonlyArray<RegExp>]> = [
  [
    "vertex.invoke",
    [
      /^aiplatform\.(projects\.locations\.)?(publishers\.models|endpoints)\.(generateContent|streamGenerateContent|countTokens|computeTokens|embedContent|batchEmbedContents|predict|rawPredict|streamRawPredict|serverStreamingPredict|streamingPredict|directPredict|directRawPredict|explain|predictLongRunning)$/,
      /^aiplatform\.(projects\.locations\.)?endpoints\.chat\.completions$/,
      /^aiplatform\.projects\.locations\.endpoints\.openapi\.(completions|embeddings|responses)$/,
      /^aiplatform\.projects\.locations\.(endpoints|endpoints\.deployedModels|publishers\.models)\.invoke\.invoke$/,
    ],
  ],
  [
    "vertex.data_read",
    [
      /^aiplatform\.projects\.locations\.(retrieveContexts|asyncRetrieveContexts|askContexts|augmentPrompt)$/,
      /^aiplatform\.(projects\.locations\.)?(memoryBanks|reasoningEngines)\.memories\.(retrieve|retrieveProfiles)$/,
      /^aiplatform\.projects\.locations\.exampleStores\.(searchExamples|fetchExamples)$/,
      /^aiplatform\.projects\.locations\.featureOnlineStores\.featureViews\.(fetchFeatureValues|streamingFetchFeatureValues|searchNearestEntities)$/,
      /^aiplatform\.projects\.locations\.featurestores\.entityTypes\.(readFeatureValues|streamingReadFeatureValues)$/,
      /^aiplatform\.projects\.locations\.indexEndpoints\.(findNeighbors|readIndexDatapoints)$/,
    ],
  ],
  ["vertex.cache_write", [/^aiplatform\.projects\.locations\.cachedContents\.(create|patch|delete)$/]],
  [
    "vertex.job_create",
    [
      /^aiplatform\.(projects\.locations\.)?(batchPredictionJobs|customJobs|hyperparameterTuningJobs|tuningJobs|pipelineJobs|trainingPipelines|nasJobs|dataLabelingJobs|evaluationJobs|evaluationRuns|notebookExecutionJobs|modelDeploymentMonitoringJobs|schedules)\.create$/,
      /^aiplatform\.(projects\.locations\.)?evaluateDataset$/,
      /^aiplatform\.projects\.locations\.tuningJobs\.rebaseTunedModel$/,
    ],
  ],
  [
    "vertex.spend_commit",
    [
      /^aiplatform\.projects\.locations\.(endpoints\.(deployModel|mutateDeployedModel)|indexEndpoints\.(deployIndex|mutateDeployedIndex)|deploymentResourcePools\.create|persistentResources\.create|deploy|deployPublisherModel|notebookRuntimes\.(assign|start))$/,
    ],
  ],
  ["vertex.token_mint", [/^aiplatform\..*\.(generateAccessToken|generateFetchAccessToken)$/]],
  ["speech.recognize", [/^speech\.projects\.locations\.recognizers\.(recognize|batchRecognize)$/]],
  [
    "speech.write",
    [
      /^speech\.projects\.locations\.config\.update$/,
      /^speech\.projects\.locations\.(recognizers|customClasses|phraseSets)\.(create|patch|delete|undelete)$/,
    ],
  ],
  ["resource.policy_write", [/^aiplatform\..*\.setIamPolicy$/]],
  ["object.read", [/^aiplatform\..*\.(download|downloadArtifact)$/]],
  ["object.write", [/^storage\.objects\.(insert|patch|update|restore|copy|rewrite|compose|move|bulkRestore)$/]],
  ["object.delete", [/^storage\.objects\.delete$/, /^storage\.folders\.deleteRecursive$/]],
  [
    "bucket.write",
    [
      /^storage\.buckets\.(insert|patch|update|delete|lockRetentionPolicy|relocate|restore)$/,
      /^storage\.buckets\.operations\.advanceRelocateBucket$/,
      /^storage\.notifications\.delete$/,
    ],
  ],
  [
    "bucket.policy_write",
    [
      /^storage\.(buckets|objects|managedFolders)\.setIamPolicy$/,
      /^storage\.(bucketAccessControls|defaultObjectAccessControls|objectAccessControls)\.(insert|patch|update|delete)$/,
    ],
  ],
  ["bucket.export_write", [/^storage\.notifications\.insert$/]],
  ["storage.hmac_key_write", [/^storage\.projects\.hmacKeys\.(create|update)$/]],
  [
    "iam.credential_write",
    [
      /^iam\.projects\.serviceAccounts\.keys\.(create|upload|enable)$/,
      /^iam\.projects\.serviceAccounts\.(signJwt|signBlob)$/,
      /^iam\.projects\.locations\.oauthClients\.credentials\.(create|patch)$/,
      /^iam\.locations\.workforcePools\.providers\.scimTenants\.tokens\.create$/,
    ],
  ],
  ["iam.credential_read", [/^iam\.projects\.locations\.oauthClients\.credentials\.(get|list)$/]],
  ["iam.credential_remove", [/^iam\.projects\.serviceAccounts\.keys\.(delete|disable)$/]],
  [
    "iam.policy_grant",
    [
      /^cloudresourcemanager\.(projects|folders|organizations|tagKeys|tagValues)\.setIamPolicy$/,
      /^iam\.projects\.serviceAccounts\.setIamPolicy$/,
      /^iam\.(projects|organizations)\.roles\.(patch|undelete)$/,
      /^iam\.locations\.workforcePools(\.providers\.scimTenants)?\.setIamPolicy$/,
      /^iam\.projects\.locations\.workloadIdentityPools\.setIamPolicy$/,
    ],
  ],
  ["iam.role_create", [/^iam\.(projects|organizations)\.roles\.create$/]],
  ["iam.role_delete", [/^iam\.(projects|organizations)\.roles\.delete$/]],
  ["iam.principal_write", [/^iam\.projects\.serviceAccounts\.(create|patch|update|delete|disable|enable|undelete)$/]],
  [
    "iam.federation_write",
    [
      /^iam\.locations\.workforcePools(\.providers(\.keys|\.scimTenants)?)?\.(create|patch|undelete)$/,
      /^iam\.locations\.workforcePools\.providers\.scimTenants\.tokens\.patch$/,
      /^iam\.locations\.workforcePools\.subjects\.undelete$/,
      /^iam\.projects\.locations\.workloadIdentityPools(\.providers(\.keys)?|\.namespaces(\.managedIdentities)?)?\.(create|patch|undelete)$/,
      /^iam\.projects\.locations\.workloadIdentityPools(\.namespaces\.managedIdentities)?\.(addAttestationRule|setAttestationRules)$/,
      /^iam\.projects\.locations\.oauthClients\.(create|patch|undelete)$/,
    ],
  ],
  [
    "iam.federation_remove",
    [
      /^iam\.locations\.workforcePools(\.providers(\.keys|\.scimTenants(\.tokens)?)?)?\.delete$/,
      /^iam\.locations\.workforcePools\.subjects\.(delete|revokeSessions)$/,
      /^iam\.projects\.locations\.workloadIdentityPools(\.providers(\.keys)?|\.namespaces(\.managedIdentities)?)?\.delete$/,
      /^iam\.projects\.locations\.workloadIdentityPools(\.namespaces\.managedIdentities)?\.removeAttestationRule$/,
      /^iam\.projects\.locations\.oauthClients(\.credentials)?\.delete$/,
    ],
  ],
  [
    "project.write",
    [
      /^cloudresourcemanager\.(projects|folders)\.(create|patch|update|move|undelete)$/,
      /^cloudresourcemanager\.(tagKeys|tagValues|tagBindings|liens)\.(create|patch|delete)$/,
      /^cloudresourcemanager\.tagValues\.tagHolds\.(create|delete)$/,
      /^cloudresourcemanager\.locations\.tagBindingCollections\.patch$/,
    ],
  ],
  ["project.org_policy_write", [/^cloudresourcemanager\.(projects|folders|organizations)\.(setOrgPolicy|clearOrgPolicy)$/]],
  ["project.delete", [/^cloudresourcemanager\.(projects|folders)\.delete$/]],
]

/**
 * The generic verb rule's reads: each verb of the pinned documents that only
 * reads metadata or state, whatever its HTTP method.
 */
export const readVerbs: ReadonlySet<string> = new Set<string>([
  "a2aGetReasoningEngine", "aggregate", "batchRead", "card", "check", "extendedAgentCard", "fetchPredictOperation",
  "fetchPublisherModelConfig", "fetchResourceSemantics", "get", "getAncestry", "getBoundaryConfig", "getCacheConfig",
  "getEffectiveOrgPolicy", "getFeedbackContext", "getIamPolicy", "getNamespaced", "getOrgPolicy", "getPoll",
  "getRagEngineConfig", "getSemanticGovernancePolicyEngine", "getStorageLayout", "getStream", "lintPolicy", "list",
  "listArtifacts", "listAttestationRules", "listAvailableOrgPolicyConstraints", "listCheckpoints", "listEvents",
  "listOptimalTrials", "listOrgPolicies", "listRevisions", "listVersions", "listWait", "lookup", "pushNotificationConfigs",
  "queryArtifactLineageSubgraph", "queryAuditableServices", "queryContextLineageSubgraph", "queryDeployedModels",
  "queryExecutionInputsAndOutputs", "queryGrantableRoles", "queryTestablePermissions", "read", "readSize", "readUsage",
  "retrieveExpressProject", "retrieveScopes", "search", "searchDataItems", "searchFeatures",
  "searchModelDeploymentMonitoringStatsAnomalies", "searchModelMonitoringAlerts", "searchModelMonitoringStats", "subscribe",
  "tasks", "testIamPermissions", "viewFullContext", "wait",
])

/**
 * The generic verb rule's writes, `write.other`: each other verb of the
 * pinned documents. `read` is for metadata only; the data reads of a Vertex
 * AI store are the `vertex.data_read` row.
 */
export const writeVerbs: ReadonlySet<string> = new Set<string>([
  "accept", "activate", "add", "addContextArtifactsAndExecutions", "addContextChildren", "addExecutionEvents",
  "addTrialMeasurement", "appendEvent", "appendEvents", "assemble", "assess", "asyncQuery", "authorizeAccess",
  "batchCancel", "batchCreate", "batchDelete", "batchImport", "batchMigrate", "batchReadFeatureValues", "bidiExecute",
  "cancel", "cancelAsyncQuery", "checkTrialEarlyStoppingState", "clearTrainingData", "compact", "complete", "copy",
  "corroborateContent", "create", "createStream", "delete", "deleteArtifact", "deleteFeatureValues", "deleteVersion",
  "deprovision", "directWrite", "disable", "enable", "enableModel", "evaluateInstances", "execute", "executeCode",
  "export", "exportFeatureValues", "exportTensorboardTimeSeries", "generate", "generateInstanceRubrics",
  "generateLossClusters", "generateSyntheticData", "generateUserScenarios", "import", "importFeatureValues", "inference",
  "ingestEvents", "insert", "mergeVersionAliases", "move", "optimizePrompt", "patch", "pause", "preview", "processData",
  "purge", "query", "readBlobData", "reboot", "recommendSpec", "remove", "removeContextChildren", "removeDatapoints",
  "removeExamples", "rename", "reportEvent", "responses", "restore", "resume", "retrieve", "rollback", "send",
  "setDefault", "setPublisherModelConfig", "signUp", "snapshot", "steer", "stop", "stream", "streamQuery", "suggest",
  "suspend", "sync", "undeployIndex", "undeployModel", "update", "updateBoundaryConfig", "updateCacheConfig",
  "updateExplanationDataset", "updateFeedbackContext", "updateRagEngineConfig", "updateSemanticGovernancePolicyEngine",
  "upgrade", "upload", "uploadArtifact", "upsertDatapoints", "upsertExamples", "validateReinforcementTuningReward",
  "write", "writeFeatureValues",
])

/** The rows that name a method id. */
export const rowsOf = (id: string): ReadonlyArray<GcpActionName> =>
  methodRows.flatMap(([action, patterns]) => (patterns.some((p) => p.test(id)) ? [action] : []))

/** A method's verb: its id's last segment. */
export const verbOf = (id: string): string => id.slice(id.lastIndexOf(".") + 1)

/** The action a method lands in: its row, else the verb rule; `undefined` when neither decides it. */
export const methodAction = (id: string): GcpActionName | undefined => {
  const rows = rowsOf(id)
  if (rows.length > 1) return undefined
  const [row] = rows
  if (row !== undefined) return row
  const verb = verbOf(id)
  return readVerbs.has(verb) ? "read" : writeVerbs.has(verb) ? "write.other" : undefined
}
