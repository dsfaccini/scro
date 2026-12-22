/**
 * What a Resource Manager operation does: the actions of one write, delete
 * or `POST` from its resource type, its operation name and its body. A
 * direct request and a resource a template declares are read by the same
 * tables. Type tables are in lower case.
 *
 * What no table names is `write.other`, or for a `DELETE` `resource.delete`;
 * an unlisted `POST …/list*` is `credential.read`.
 */
import type { JsonObject, JsonValue } from "../github/classify/json"
import type { AzureActionName } from "./actions"
import { credentialReads, credentialRotations, listReads } from "./credential-operations"
import { at, eachMember, isUnknown, lower, member, present } from "./values"

/** `{type}: {action} …` lines as `{type}/{action}`, in lower case. */
export const operationNames = (table: string): ReadonlyArray<string> =>
  table
    .trim()
    .split("\n")
    .flatMap((line) => {
      const [type = "", actions = ""] = line.split(": ")
      return actions.split(" ").map((action) => `${type}/${action}`.toLowerCase())
    })

const names = (...values: ReadonlyArray<string>): ReadonlySet<string> => new Set(values)

const credentialPosts = new Set(operationNames(credentialReads))
const rotations = new Set(operationNames(credentialRotations))
const plainLists = new Set(operationNames(listReads))

/** The reads that answer with a credential: every other `GET` is `read`. */
const credentialGets = names(
  "microsoft.documentdb/databaseaccounts/readonlykeys",
  "microsoft.network/connections/sharedkey",
  // `functions/admin/token`: the path reads `admin` as a function's name.
  "microsoft.web/sites/functions/token",
  "microsoft.web/sites/slots/functions/token",
  "microsoft.web/sourcecontrols",
)

/** The `POST` operations that only read. The proxy process's mint guard covers each (`azure_read_posts.json`). */
export const readPosts = names(
  "microsoft.authorization/checkaccess",
  "microsoft.capacity/calculateexchange",
  "microsoft.capacity/calculateprice",
  "microsoft.compute/virtualmachines/instanceview",
  "microsoft.costmanagement/forecast",
  "microsoft.costmanagement/query",
  "microsoft.management/getentities",
  "microsoft.network/networkwatchers/connectivitycheck",
  "microsoft.network/networkwatchers/ipflowverify",
  "microsoft.network/networkwatchers/nexthop",
  "microsoft.network/networkwatchers/securitygroupview",
  "microsoft.network/networkwatchers/topology",
  "microsoft.operationalinsights/workspaces/query",
  "microsoft.policyinsights/checkpolicyrestrictions",
  "microsoft.policyinsights/policyevents/queryresults",
  "microsoft.policyinsights/policystates/queryresults",
  "microsoft.policyinsights/policystates/summarize",
  "microsoft.resourcegraph/resourceshistory",
  "microsoft.resourcegraph/resources",
  "microsoft.resources/calculatetemplatehash",
  "microsoft.resources/checkresourcename",
  "microsoft.resources/checkzonepeers",
  "microsoft.resources/deployments/exporttemplate",
  "microsoft.resources/deployments/validate",
  "microsoft.resources/deployments/whatif",
  "microsoft.resources/deploymentstacks/exporttemplate",
  "microsoft.resources/deploymentstacks/validate",
  "microsoft.resources/subscriptions/resourcegroups/exporttemplate",
  "microsoft.resources/subscriptions/resourcegroups/validatemoveresources",
  "microsoft.web/validate",
)

/** The namespaces whose resources `resource.write` covers: compute, storage, network, data, apps and monitoring. */
const writeNamespaces = names(
  "microsoft.apimanagement",
  "microsoft.app",
  "microsoft.appconfiguration",
  "microsoft.batch",
  "microsoft.cache",
  "microsoft.cdn",
  "microsoft.cognitiveservices",
  "microsoft.compute",
  "microsoft.containerinstance",
  "microsoft.containerregistry",
  "microsoft.containerservice",
  "microsoft.dashboard",
  "microsoft.databricks",
  "microsoft.datafactory",
  "microsoft.dbformariadb",
  "microsoft.dbformysql",
  "microsoft.dbforpostgresql",
  "microsoft.devices",
  "microsoft.documentdb",
  "microsoft.eventgrid",
  "microsoft.eventhub",
  "microsoft.insights",
  "microsoft.keyvault",
  "microsoft.kusto",
  "microsoft.loadtestservice",
  "microsoft.logic",
  "microsoft.machinelearningservices",
  "microsoft.managedidentity",
  "microsoft.monitor",
  "microsoft.network",
  "microsoft.notificationhubs",
  "microsoft.operationalinsights",
  "microsoft.operationsmanagement",
  "microsoft.portal",
  "microsoft.recoveryservices",
  "microsoft.relay",
  "microsoft.search",
  "microsoft.servicebus",
  "microsoft.servicefabric",
  "microsoft.signalrservice",
  "microsoft.sql",
  "microsoft.sqlvirtualmachine",
  "microsoft.storage",
  "microsoft.streamanalytics",
  "microsoft.synapse",
  "microsoft.web",
)

/** The types of `microsoft.resources` that `resource.write` covers. */
const writeTypes = names("microsoft.resources/subscriptions/resourcegroups", "microsoft.resources/tags", "microsoft.resources/subscriptions/tagnames", "microsoft.resources/subscriptions/tagnames/tagvalues")

export const roleAssignmentType = "microsoft.authorization/roleassignments"
export const deploymentType = "microsoft.resources/deployments"
export const deploymentStackType = "microsoft.resources/deploymentstacks"
export const resourceGroupType = "microsoft.resources/subscriptions/resourcegroups"
const vaultType = "microsoft.keyvault/vaults"
const accessPoliciesType = "microsoft.keyvault/vaults/accesspolicies"

/** Types that give access wider than one role in one resource group, or that decide who can. */
const broadAccessTypes = names(
  "microsoft.authorization/accessreviewscheduledefinitions",
  "microsoft.authorization/classicadministrators",
  "microsoft.authorization/denyassignments",
  "microsoft.authorization/roleassignmentapprovals",
  "microsoft.authorization/roleassignmentschedulerequests",
  "microsoft.authorization/roledefinitions",
  "microsoft.authorization/roleeligibilityschedulerequests",
  "microsoft.authorization/rolemanagementpolicies",
  "microsoft.authorization/rolemanagementpolicyassignments",
  "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials",
  "microsoft.managedservices/registrationassignments",
  "microsoft.managedservices/registrationdefinitions",
)
/** Of those, the types whose delete widens access or changes a definition. */
const broadDeletes = names(
  "microsoft.authorization/denyassignments",
  "microsoft.authorization/roledefinitions",
  "microsoft.authorization/rolemanagementpolicies",
  "microsoft.authorization/rolemanagementpolicyassignments",
)

/** Access a service keeps itself, beside Azure's roles. */
const serviceAccessTypes = /^(?:microsoft\.documentdb\/databaseaccounts\/(?:sql|mongodb|table|cassandra|gremlin)?(?:role|user)(?:assignments|definitions)|microsoft\.(?:sql\/(?:servers|managedinstances)|dbfor(?:mysql|postgresql|mariadb)\/(?:flexible)?servers)\/(?:administrators|azureadonlyauthentications|users)|microsoft\.kusto\/clusters(?:\/databases)?\/principalassignments|microsoft\.cache\/redis(?:enterprise\/databases)?\/accesspolic(?:ies|yassignments)|microsoft\.storage\/storageaccounts\/localusers|microsoft\.containerregistry\/registries\/(?:tokens|scopemaps)|microsoft\.synapse\/workspaces\/(?:administrators|sqladministrators))$/

const policyTypes = /^microsoft\.authorization\/(?:policy(?:set)?definitions|policyassignments|policyexemptions)(?:\/versions)?$/
const lockType = "microsoft.authorization/locks"

const vaultContents = /^microsoft\.keyvault\/(?:vaults|managedhsms)\/(?:secrets|keys|certificates)(?:\/versions)?$/

const codeTypes = /^(?:microsoft\.(?:compute\/virtualmachine(?:s|scalesets)(?:\/virtualmachines)?|hybridcompute\/machines|azurestackhci\/virtualmachineinstances|connectedvmwarevsphere\/virtualmachineinstances|scvmm\/virtualmachineinstances)\/(?:extensions|runcommands)|microsoft\.resources\/deploymentscripts|microsoft\.containerregistry\/registries\/(?:tasks|taskruns)|microsoft\.automation\/automationaccounts\/(?:runbooks|runbooks\/draft|jobs|jobschedules|webhooks|modules)|microsoft\.web\/sites(?:\/slots)?\/(?:extensions|instances\/extensions|functions|sourcecontrols|triggeredwebjobs|continuouswebjobs)|microsoft\.kusto\/clusters\/databases\/scripts|microsoft\.avs\/privateclouds\/scriptexecutions|microsoft\.virtualmachineimages\/imagetemplates|microsoft\.kubernetesconfiguration\/(?:extensions|fluxconfigurations))$/

const codePosts = names(
  "microsoft.compute/virtualmachines/runcommand",
  "microsoft.compute/virtualmachinescalesets/virtualmachines/runcommand",
  "microsoft.containerregistry/registries/schedulerun",
  "microsoft.containerservice/managedclusters/runcommand",
  "microsoft.virtualmachineimages/imagetemplates/run",
)

const networkTypes = /^(?:microsoft\.network\/(?:networksecuritygroups(?:\/securityrules)?|applicationsecuritygroups|publicipaddresses|publicipprefixes|virtualnetworks\/virtualnetworkpeerings|azurefirewalls|firewallpolicies(?:\/.+)?|ipgroups|applicationgateways|frontdoors|privatelinkservices|virtualnetworkgateways|connections|vpngateways(?:\/.+)?|p2svpngateways|expressroutecircuits(?:\/.+)?|networkmanagers(?:\/.+)?|networksecurityperimeters(?:\/.+)?|bastionhosts|localnetworkgateways)|microsoft\.[a-z0-9.]+\/.+\/(?:firewallrules|ipv6firewallrules|outboundfirewallrules|virtualnetworkrules|networkrulesets|networksecurityperimeterconfigurations|privateendpointconnections))$/

/** Types that hold data a delete can lose for good. */
const dataTypes = /^(?:microsoft\.(?:storage\/storageaccounts|sql\/(?:servers|managedinstances)|dbfor[a-z]+\/|documentdb\/|cache\/|kusto\/clusters|synapse\/workspaces|netapp\/netappaccounts|recoveryservices\/vaults|dataprotection\/backupvaults|operationalinsights\/workspaces|keyvault\/|datalakestore\/accounts|machinelearningservices\/workspaces|appconfiguration\/configurationstores|containerregistry\/registries)|microsoft\.compute\/(?:disks|snapshots|restorepointcollections))/

export const holdsData = (type: string): boolean => dataTypes.test(type)

const powerNamespaces = names(
  "microsoft.app",
  "microsoft.compute",
  "microsoft.containerinstance",
  "microsoft.containerservice",
  "microsoft.dbformysql",
  "microsoft.dbforpostgresql",
  "microsoft.devtestlab",
  "microsoft.machinelearningservices",
  "microsoft.network",
  "microsoft.sql",
  "microsoft.web",
)
const powerPosts = names("start", "stop", "restart", "deallocate", "poweroff")

const spendNamespaces = names("microsoft.billingbenefits", "microsoft.capacity", "microsoft.marketplaceordering", "microsoft.saas")

const namespaceOf = (type: string): string => type.split("/", 1)[0] ?? ""

/** The body members that let more callers in when they hold what `opens` accepts. */
const exposing: Readonly<Record<string, (value: JsonValue, holder: JsonObject) => boolean>> = {
  publicnetworkaccess: (v) => lower(v) !== "disabled",
  allowblobpublicaccess: (v) => v !== false,
  publicaccess: (v) => lower(v) !== "none",
  defaultaction: (v) => lower(v) === "allow",
  external: (v) => v === true,
  publicipaddress: present,
  publicipaddressconfiguration: present,
  ipsecurityrestrictions: present,
  iprules: present,
  enablepublicip: (v) => v === true,
  type: (v, holder) => lower(v) === "public" && member(holder, "ports") !== undefined,
}
/** The members around those: one scro cannot read may hold them. */
const exposingParents = names("properties", "networkacls", "networkruleset", "configuration", "ingress", "siteconfig", "network", "networkprofile", "ipaddress", "ipconfigurations", "virtualmachineprofile")

const opensNetwork = (body: JsonValue | undefined): boolean => {
  let found = false
  eachMember(body, (name, value, holder) => {
    if (value === null) return
    if (Object.hasOwn(exposing, name)) found ||= isUnknown(value) || exposing[name]?.(value, holder) === true
    else if (exposingParents.has(name)) found ||= isUnknown(value)
  })
  return found
}

const anyAddressValues = names("*", "0.0.0.0/0", "::/0", "0.0.0.0", "internet", "any")
const sourceMembers = names("sourceaddressprefix", "sourceaddressprefixes", "sourceaddresses", "addressprefix", "addressprefixes", "startipaddress", "ipaddress", "ipaddressorrange", "value")

/** Whether a rule that lets traffic in names every address as its source. */
export const admitsAnyAddress = (body: JsonValue | undefined): boolean => {
  let found = false
  eachMember(body, (name, value, holder) => {
    if (!sourceMembers.has(name) || lower(member(holder, "access")) === "deny" || lower(member(holder, "direction")) === "outbound") return
    found ||= (Array.isArray(value) ? value : [value]).some((v) => anyAddressValues.has(lower(v) ?? ""))
  })
  return found
}

/** Members that make a machine run what the request holds: its first-boot data, or an extension inside its profile. */
const codeMembers = names("customdata", "userdata", "extensionprofile")

export const setsFirstBoot = (body: JsonValue | undefined): boolean => {
  let found = false
  eachMember(body, (name, value) => {
    found ||= codeMembers.has(name) && present(value)
  })
  return found
}

export const setsConfidentialPolicy = (body: JsonValue | undefined): boolean => {
  let found = false
  eachMember(body, (name, value) => {
    found ||= name === "ccepolicy" && value !== null
  })
  return found
}

const attachesIdentity = (body: JsonValue | undefined): boolean => {
  const identity = member(body, "identity")
  if (!present(identity)) return false
  const type = member(identity, "type")
  return type === undefined || isUnknown(type) || lower(type) !== "none"
}

/** Whether a vault write sets access policies, or leaves role-based access for them. */
const opensVault = (body: JsonValue | undefined): boolean => {
  const byRole = at(body, "properties", "enableRbacAuthorization")
  return present(at(body, "properties", "accessPolicies")) || (byRole !== undefined && byRole !== null && byRole !== true)
}

/** A key of a function app that the request may set. */
const functionKeyTypes = /^microsoft\.web\/sites(?:\/slots)?\/(?:functions\/keys|host\/(?:functionkeys|systemkeys|masterkey))$/

/** Types whose write answers carry their keys, so a write of one is a credential read too. */
const keyAnswerTypes = names("microsoft.cache/redis")

/** The servers and clusters whose own body can name who administers them. */
const adminBodies: ReadonlyArray<readonly [RegExp, ReadonlyArray<string>]> = [
  [/^microsoft\.(?:sql\/(?:servers|managedinstances)|dbfor(?:mysql|postgresql|mariadb)\/(?:flexible)?servers)$/, ["properties", "administrators"]],
  [/^microsoft\.containerservice\/managedclusters$/, ["properties", "aadProfile", "adminGroupObjectIDs"]],
]

/** The first action of a write to `type`, but for a role assignment and a deployment, which `classify.ts` reads. */
const writeAction = (type: string): AzureActionName => {
  // Resource Manager proxies these to the Functions host, its files included.
  if (type.includes("/hostruntime")) return "code.run"
  if (functionKeyTypes.test(type)) return "credential.rotate"
  if (broadAccessTypes.has(type)) return "access.grant_broad"
  if (serviceAccessTypes.test(type)) return "access.grant"
  if (policyTypes.test(type)) return "policy.write"
  if (vaultContents.test(type)) return "secret.write"
  if (type === accessPoliciesType) return "vault.access_write"
  if (codeTypes.test(type)) return "code.run"
  if (spendNamespaces.has(namespaceOf(type))) return "spend.commit"
  if (networkTypes.test(type)) return "network.expose"
  return writeNamespaces.has(namespaceOf(type)) || writeTypes.has(type) ? "resource.write" : "write.other"
}

/** Every action of a write to `type` with `body`, the write itself first. */
export const writeActions = (type: string, body: JsonValue | undefined): ReadonlyArray<AzureActionName> => {
  const first = writeAction(type)
  const more: ReadonlyArray<readonly [AzureActionName, boolean]> = [
    ["code.run", setsFirstBoot(body)],
    ["network.expose", opensNetwork(body)],
    ["vault.access_write", type === vaultType && opensVault(body)],
    ["identity.use", attachesIdentity(body)],
    ["credential.read", keyAnswerTypes.has(type)],
    ["access.grant", adminBodies.some(([types, path]) => types.test(type) && present(at(body, ...path)))],
  ]
  return [first, ...more.flatMap(([action, found]) => (found && action !== first ? [action] : []))]
}

export const deleteAction = (type: string): AzureActionName => {
  if (type === resourceGroupType) return "group.delete"
  if (type === "microsoft.resources/subscriptions") return "subscription.cancel"
  if (type === lockType) return "lock.delete"
  if (broadDeletes.has(type)) return "access.grant_broad"
  if (type === roleAssignmentType || broadAccessTypes.has(type) || serviceAccessTypes.test(type)) return "access.revoke"
  if (policyTypes.test(type)) return "policy.write"
  if (type === accessPoliciesType) return "vault.access_write"
  if (spendNamespaces.has(namespaceOf(type))) return "spend.commit"
  return "resource.delete"
}

export const readAction = (operation: string): AzureActionName => (credentialGets.has(operation) ? "credential.read" : "read")

/** The action of a `POST` by its operation, `{type}/{name}` in lower case. */
export const postAction = (operation: string): AzureActionName => {
  const cut = operation.lastIndexOf("/")
  const type = operation.slice(0, cut)
  const name = operation.slice(cut + 1)
  const namespace = namespaceOf(operation)
  if (operation === "microsoft.authorization/elevateaccess") return "access.grant_broad"
  // Makes an Application Insights API key and answers with it.
  if (operation === "microsoft.insights/components/apikeys") return "credential.read"
  if (name === "cancel" && (namespace === "microsoft.subscription" || type.endsWith("/billingsubscriptions"))) return "subscription.cancel"
  if (name === "purge") return namespace === "microsoft.keyvault" ? "secret.purge" : "resource.delete"
  if (type === "microsoft.containerinstance/containergroups/containers" && (name === "exec" || name === "attach")) return "shell.open"
  if (operation === "microsoft.containerinstance/sandboxgroups/connect" || operation === "microsoft.serialconsole/serialports/connect") return "shell.open"
  if (codePosts.has(operation)) return "code.run"
  if (operation === "microsoft.network/bastionhosts/createshareablelinks") return "network.expose"
  if (credentialPosts.has(operation)) return "credential.read"
  if (rotations.has(operation) || /^(?:regenerate|rotate)/.test(name)) return "credential.rotate"
  if (plainLists.has(operation) || readPosts.has(operation) || name === "checknameavailability") return "read"
  if (name.startsWith("list")) return "credential.read"
  if (powerPosts.has(name) && powerNamespaces.has(namespace)) return "compute.power"
  if (/^(?:bulk)?delete/.test(name)) return "resource.delete"
  if (spendNamespaces.has(namespace)) return "spend.commit"
  return name === "register" && type === namespace ? "resource.write" : "write.other"
}
