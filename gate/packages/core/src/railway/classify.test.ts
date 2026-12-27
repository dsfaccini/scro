/**
 * The Railway classifier (`classify.ts`, `graphql.ts`, `read.ts`): the
 * upload route, targets and lookups (§8.3), the splits of §8.5, the
 * findings of §8.6, and the stage-then-commit flow (§8.4).
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import type { JsonObject } from "../github/classify/json"
import type { RailwayActionName } from "./actions"
import type { RailwayAction } from "./classified"
import { classifyRailwayCall, type RailwayClassification } from "./classify"
import { cli, op } from "./real-requests.fixture"
import { call, gql, ids, type Sent, up } from "./requests.fixture"

const { workspace, project, environment, production, service, database, deployment, volume, volumeInstance } = ids

const classified = (sent: Sent): RailwayClassification => {
  const out = classifyRailwayCall(call(sent))
  if (Result.isFailure(out)) throw new Error(`${out.failure.code}: ${out.failure.message}`)
  return out.success
}

const actionsOf = (sent: Sent): ReadonlyArray<RailwayActionName> => classified(sent).actions.map((a) => a.action)

/** The one action of `name` the request emits. */
const the = (sent: Sent, name: RailwayActionName): RailwayAction => {
  const found = classified(sent).actions.filter((a) => a.action === name)
  assert.strictEqual(found.length, 1, `${name} in ${JSON.stringify(classified(sent).actions.map((a) => a.action))}`)
  const [a] = found
  if (a === undefined) throw new Error("no action")
  return a
}

const targets = (a: RailwayAction) => ({
  workspace: a.workspace,
  project: a.project,
  environment: a.environment,
  service: a.service,
  resource: a.resource,
  unknown: [...a.unknown].toSorted(),
  unresolved: [...a.unresolved].toSorted(),
})

const envVars = { projectId: project, environmentId: environment, serviceId: service }

describe("the upload route (§8.2 step 10)", () => {
  it("is service.deploy on the path's project and environment and the query's service", () => {
    const c = classified(up(service))
    assert.deepStrictEqual(
      c.actions.map((a) => a.action),
      ["service.deploy"],
    )
    const [a] = c.actions
    if (a === undefined) throw new Error("no action")
    assert.deepStrictEqual(targets(a), { workspace: undefined, project, environment, service, resource: "", unknown: [], unresolved: ["project", "workspace"] })
    assert.deepStrictEqual(c.lookups, [
      { kind: "environment", environmentId: environment },
      { kind: "project", projectId: project },
    ])
  })

  it("with an empty serviceId creates a service and deploys it, shown as new", () => {
    const c = classified(up(""))
    assert.deepStrictEqual(
      c.actions.map((a) => [a.action, a.service, a.newService]),
      [
        ["service.create", "", true],
        ["service.deploy", "", true],
      ],
    )
  })

  it("takes a message as url::form_urlencoded writes it, a space as +", () => {
    assert.deepStrictEqual(actionsOf(up(service, "fix+the+build")), ["service.deploy"])
  })
})

describe("variables (§8.5 variable.write, R§2)", () => {
  it("writes on the request's targets and finds the redeploy that skipDeploys' default makes (R§5)", () => {
    const c = classified(cli("gql/mutations/strings/VariableCollectionUpsert.graphql", { ...envVars, variables: { PORT: "8080" } }))
    const a = the(cli("gql/mutations/strings/VariableCollectionUpsert.graphql", { ...envVars, variables: { PORT: "8080" } }), "variable.write")
    // The request names the project; the environment's lookup confirms it (R§8).
    assert.deepStrictEqual(targets(a), { workspace: undefined, project, environment, service, resource: "", unknown: [], unresolved: ["project", "workspace"] })
    assert.deepStrictEqual(c.findings, [{ kind: "redeploys" }])
  })

  it("finds replace and no redeploy with skipDeploys", () => {
    const c = classified(
      op("mutation($input: VariableCollectionUpsertInput!) { variableCollectionUpsert(input: $input) }", {
        input: { ...envVars, variables: { A: "1" }, replace: true, skipDeploys: true },
      }),
    )
    assert.deepStrictEqual(c.findings, [{ kind: "variables-replaced" }])
  })

  it("adds secret.read on what each reference names, and nothing for the service's own variables or a generator", () => {
    const c = classified(
      cli("gql/mutations/strings/VariableCollectionUpsert.graphql", {
        ...envVars,
        variables: {
          DATABASE_URL: "${{Postgres.DATABASE_URL}}",
          KEY: "${{ shared.API_KEY }}",
          URL: "https://${{RAILWAY_PUBLIC_DOMAIN}}:${{PORT}}",
          TOKEN: '${{ secret(32, "abc") }}',
        },
      }),
    )
    const reads = c.actions.filter((a) => a.action === "secret.read")
    assert.deepStrictEqual(
      reads.map((a) => [a.reference?.text, a.service, a.serviceName, a.unresolved.includes("service")]),
      [
        ["${{Postgres.DATABASE_URL}}", undefined, "Postgres", true],
        ["${{ shared.API_KEY }}", "", undefined, false],
      ],
    )
    assert.deepStrictEqual(
      c.findings.filter((f) => f.kind === "variable-reference"),
      [
        { kind: "variable-reference", reference: "${{Postgres.DATABASE_URL}}" },
        { kind: "variable-reference", reference: "${{ shared.API_KEY }}" },
      ],
    )
  })

  it("names no service for a shared variable", () => {
    const a = the(op("mutation($input: VariableUpsertInput!) { variableUpsert(input: $input) }", { input: { projectId: project, environmentId: environment, name: "A", value: "1" } }), "variable.write")
    assert.strictEqual(a.service, "")
    assert.deepStrictEqual(a.unknown, [])
  })
})

describe("targets (§8.3)", () => {
  it("a serviceCreate with no environment reaches every environment, the service shown as new", () => {
    const a = the(cli("gql/mutations/strings/ServiceCreate.graphql", { projectId: project }), "service.create")
    assert.deepStrictEqual([a.environment, a.service, a.newService, a.unresolved.includes("fork")], ["*", "", true, false])
  })

  it("a serviceCreate in an environment needs the lookup that tells whether it is a fork (A2)", () => {
    const a = the(cli("gql/mutations/strings/ServiceCreate.graphql", { projectId: project, environmentId: environment }), "service.create")
    assert.strictEqual(a.environment, environment)
    assert.include(a.unresolved, "fork")
    assert.deepInclude(a.lookups, { kind: "environment", environmentId: environment })
  })

  it("marks a create whose answer's id can only be the new resource's, and no other", () => {
    const input = { input: { projectId: project, name: "pr-1", sourceEnvironmentId: production } }
    const marked = (selection: string, before = "", after = "") =>
      classified(op(`mutation($input: EnvironmentCreateInput!) { ${before}environmentCreate(input: $input) { ${selection} }${after} }`, input)).actions.map((a) => a.answersCreatedId)
    assert.deepStrictEqual(marked("id"), [true])
    assert.deepStrictEqual(marked("id name sourceEnvironment { id }"), [true])
    assert.deepStrictEqual(marked("name"), [undefined])
    assert.deepStrictEqual(marked("id: projectId"), [undefined])
    assert.deepStrictEqual(marked("made: id"), [undefined])
    assert.deepStrictEqual(marked("id other: name"), [undefined])
    assert.deepStrictEqual(marked("... on Environment { id: projectId }"), [undefined])
    assert.deepStrictEqual(marked("id ... on Environment { name }"), [undefined])
    assert.deepStrictEqual(marked("id @include(if: true)"), [undefined])
    assert.deepStrictEqual(marked("id", "made: "), [undefined])
    assert.isTrue(marked("id", "", " again: environmentCreate(input: $input) { id }").every((m) => m === undefined))
  })

  it("a serviceDelete with no environment reaches every one, and looks up the service's volumes", () => {
    const a = the(op("mutation($id: String!) { serviceDelete(id: $id) }", { id: service }), "service.delete")
    assert.deepStrictEqual(targets(a), { workspace: undefined, project: undefined, environment: "*", service, resource: "", unknown: [], unresolved: ["project", "stores", "workspace"] })
    assert.deepInclude(a.lookups, { kind: "service", serviceId: service })
  })

  it("serviceKindUpdate redeploys in every environment (R§5)", () => {
    const a = the(op("mutation($input: ServiceKindUpdateInput!) { serviceKindUpdate(input: $input) }", { input: { serviceId: service, kind: "WEBSITE" } }), "service.deploy")
    assert.strictEqual(a.environment, "*")
  })

  it("a deployment by id is looked up for its project, environment and service", () => {
    const a = the(cli("gql/mutations/strings/DeploymentRedeploy.graphql", { id: deployment }), "service.deploy")
    assert.deepStrictEqual(targets(a), {
      workspace: undefined,
      project: undefined,
      environment: undefined,
      service: undefined,
      resource: "",
      unknown: [],
      unresolved: ["environment", "project", "service", "workspace"],
    })
    assert.deepStrictEqual(a.lookups, [{ kind: "deployment", deploymentId: deployment }])
  })

  it("a volume instance by id is looked up", () => {
    const a = the(cli("gql/mutations/strings/VolumeInstanceBackupCreate.graphql", { volumeInstanceId: volumeInstance }), "volume.write")
    assert.deepStrictEqual(a.lookups, [{ kind: "volume-instance", volumeInstanceId: volumeInstance }])
  })

  it("a domain delete by id shows the id alone (§8.3)", () => {
    const a = the(cli("gql/mutations/strings/ServiceDomainDelete.graphql", { id: ids.domain }), "domain.write")
    assert.isTrue(a.idOnly)
    assert.strictEqual(a.resource, `domain/${ids.domain}`)
    assert.includeMembers([...a.unknown], ["project", "environment", "service"])
  })

  it("a volume attach with no environment reaches every one and shows the volume alone", () => {
    const c = classified(op("mutation($v: String!, $input: VolumeInstanceUpdateInput!) { volumeInstanceUpdate(volumeId: $v, input: $input) }", { v: volume, input: { serviceId: database } }))
    const a = the(op("mutation($v: String!, $input: VolumeInstanceUpdateInput!) { volumeInstanceUpdate(volumeId: $v, input: $input) }", { v: volume, input: { serviceId: database } }), "volume.write")
    assert.deepStrictEqual([a.environment, a.service, a.resource, a.idOnly], ["*", database, `volume/${volume}`, true])
    assert.deepStrictEqual(c.findings, [{ kind: "volume-attached", service: database }])
  })

  it("egress gateway writes with allEnvironments reach every environment", () => {
    const a = the(cli("gql/mutations/strings/EgressGatewayAssociationsClear.graphql", { input: { environmentId: environment, serviceId: service, allEnvironments: true } }), "network.write")
    assert.strictEqual(a.environment, "*")
  })

  it("an environment created from another targets the source and finds the copy", () => {
    const c = classified(op("mutation($input: EnvironmentCreateInput!) { environmentCreate(input: $input) { id } }", { input: { projectId: project, name: "pr-1", sourceEnvironmentId: production } }))
    assert.strictEqual(the(op("mutation($input: EnvironmentCreateInput!) { environmentCreate(input: $input) { id } }", { input: { projectId: project, name: "pr-1", sourceEnvironmentId: production } }), "environment.write").environment, production)
    assert.deepStrictEqual(c.findings, [{ kind: "environment-copied", source: production }])
  })

  it("a locked row carries what the request names, with no lookup", () => {
    const a = the(cli("gql/mutations/strings/ProjectScheduleDelete.graphql", { id: project }), "project.delete")
    assert.isAbove(a.lookups.length, 0)
    const destroy = the(op("mutation($id: String!) { projectDelete(id: $id) }", { id: project }), "store.destroy")
    assert.deepStrictEqual(targets(destroy), { workspace: "", project, environment: "", service: "", resource: "", unknown: [], unresolved: [] })
    assert.deepStrictEqual(destroy.lookups, [])
  })

  it("an allow row needs no lookup", () => {
    const c = classified(cli("gql/mutations/strings/CliEventTrack.graphql", { input: { command: "up", success: true, projectId: project } }))
    assert.deepStrictEqual(c.lookups, [])
    assert.deepStrictEqual(
      c.actions.map((a) => a.action),
      ["telemetry.send"],
    )
  })

  it("refuses an id a glob or a name could read as something else", () => {
    const out = classifyRailwayCall(call(cli("gql/mutations/strings/ServiceDomainCreate.graphql", { environmentId: "*", serviceId: service })))
    assert.isTrue(Result.isFailure(out) && out.failure.code === "bad-id")
  })
})

describe("splits (§8.5)", () => {
  it("projectUpdate making the project public is project.make_public, and PR deploys are a finding", () => {
    assert.deepStrictEqual(actionsOf(op("mutation($id: String!) { projectUpdate(id: $id, input: { isPublic: true }) { id } }", { id: project })), ["project.make_public"])
    const c = classified(op("mutation($id: String!) { projectUpdate(id: $id, input: { prDeploys: true, name: \"x\" }) { id } }", { id: project }))
    assert.deepStrictEqual(
      c.actions.map((a) => a.action),
      ["project.write"],
    )
    assert.deepStrictEqual(c.findings, [{ kind: "pr-deploys" }])
  })

  it("a shell token is sandbox.exec for a sandbox and shell.service otherwise", () => {
    const sandbox = the(cli("gql/mutations/strings/GenerateShellToken.graphql", { input: { environmentId: environment, instanceId: "sbx-1", kind: "sandbox", scope: "shell" } }), "sandbox.exec")
    assert.deepStrictEqual([sandbox.resource, sandbox.service], ["sandbox/sbx-1", ""])
    assert.deepStrictEqual(actionsOf(cli("gql/mutations/strings/GenerateShellToken.graphql", { input: { environmentId: environment, instanceId: "i-1", serviceId: service, scope: "shell" } })), ["shell.service"])
  })

  it("a webhook test of a rule adds secret.read, both shown by the rule's id", () => {
    const c = classified(op("mutation($r: String, $u: String!) { webhookTest(notificationRuleId: $r, url: $u, payload: \"{}\") }", { r: "rule-1", u: "https://example.org/hook" }))
    assert.deepStrictEqual(
      c.actions.map((a) => [a.action, a.resource, a.idOnly]),
      [
        ["notification.write", "rule/rule-1", true],
        ["secret.read", "rule/rule-1", true],
      ],
    )
    assert.deepStrictEqual(actionsOf(op("mutation($u: String!) { webhookTest(url: $u, payload: \"{}\") }", { u: "https://example.org/hook" })), ["notification.write"])
  })

  it("a staged templateRevert is database.write (A1)", () => {
    assert.deepStrictEqual(actionsOf(cli("gql/mutations/strings/TemplateRevert.graphql", { input: { environmentId: environment, projectId: project, rootServiceId: database, templateCode: "ha-postgres", stageOnly: true } })), ["database.write"])
  })

  it("a cloudAgentFork dispatches, with or without a prompt (A3)", () => {
    assert.deepStrictEqual(actionsOf(op("mutation($id: ID!) { cloudAgentFork(id: $id) { id } }", { id: "agent-1" })), ["cloud_agent.dispatch"])
  })

  it("a backup restore that wipes services destroys until known (R§5)", () => {
    assert.deepStrictEqual(actionsOf(cli("gql/mutations/strings/VolumeInstanceBackupRestore.graphql", { volumeInstanceId: volumeInstance, wipeServiceIds: [service] })), ["store.destroy"])
  })

  it("a volume state that names a delete destroys", () => {
    assert.deepStrictEqual(actionsOf(op("mutation($v: String!) { volumeInstanceUpdate(volumeId: $v, input: { state: DELETED }) }", { v: volume })), ["store.destroy"])
  })

  it("serviceInstanceUpdate splits by member: what code runs is service.source_write, an EXEC healthcheck too", () => {
    const doc = "mutation($s: String!, $e: String, $input: ServiceInstanceUpdateInput!) { serviceInstanceUpdate(serviceId: $s, environmentId: $e, input: $input) }"
    assert.deepStrictEqual(actionsOf(op(doc, { s: service, e: environment, input: { startCommand: "x", numReplicas: 2 } })), ["service.source_write", "service.settings_write"])
    assert.deepStrictEqual(actionsOf(op(doc, { s: service, e: environment, input: { healthcheckType: "EXEC" } })), ["service.source_write"])
    assert.deepStrictEqual(actionsOf(op(doc, { s: service, e: environment, input: { healthcheckType: "HTTP", healthcheckPort: 8080 } })), ["service.settings_write"])
  })

  it("classifies RailQL queries as data.read with service=* for environmentId, workspace-only for workspaceId, and refuses both or neither", () => {
    const byEnv = the(
      op("query($e: String, $q: String!, $s: DateTime!) { railqlQuery(environmentId: $e, query: $q, startDate: $s) { __typename } }", {
        e: environment,
        q: "logs",
        s: "2026-12-26T00:00:00Z",
      }),
      "data.read",
    )
    assert.deepStrictEqual([byEnv.environment, byEnv.service], [environment, "*"])
    assert.deepInclude(byEnv.lookups, { kind: "environment", environmentId: environment })
    const byWs = the(
      op("query($w: String, $q: String!, $s: DateTime!) { railqlQuery(workspaceId: $w, query: $q, startDate: $s) { __typename } }", {
        w: workspace,
        q: "usage",
        s: "2026-12-26T00:00:00Z",
      }),
      "data.read",
    )
    assert.deepStrictEqual([byWs.workspace, byWs.project, byWs.environment, byWs.service], [workspace, "", "", ""])
    const both = classifyRailwayCall(
      call(
        op("query($e: String, $w: String, $q: String!, $s: DateTime!) { railqlQuery(environmentId: $e, workspaceId: $w, query: $q, startDate: $s) { __typename } }", {
          e: environment,
          w: workspace,
          q: "logs",
          s: "2026-12-26T00:00:00Z",
        }),
      ),
    )
    assert.isTrue(Result.isFailure(both) && both.failure.code === "bad-value")
    const neither = classifyRailwayCall(
      call(
        op("query($q: String!, $s: DateTime!) { railqlQuery(query: $q, startDate: $s) { __typename } }", {
          q: "logs",
          s: "2026-12-26T00:00:00Z",
        }),
      ),
    )
    assert.isTrue(Result.isFailure(neither) && neither.failure.code === "bad-value")
    assert.deepStrictEqual(actionsOf(op("query($w: String) { railqlSchema(workspaceId: $w) { __typename } }", { w: workspace })), ["read"])
    assert.deepStrictEqual(actionsOf(op("query($w: String, $q: String!) { railqlValidate(workspaceId: $w, query: $q) { valid keys } }", { w: workspace, q: "logs" })), ["read"])
    assert.deepStrictEqual(actionsOf(op("query($p: String!, $r: String!) { signalRollout(projectId: $p, rolloutId: $r) }", { p: project, r: "roll-1" })), ["read"])
    assert.deepStrictEqual(actionsOf(op("query { changelogEntries(limit: 1) { url previewImageUrl } }")), ["read"])
  })

  it("emits volume.write, volume-instance lookup, and a finding when sandboxCreate forks a durable volume", () => {
    const doc = "mutation($input: SandboxCreateInput!) { sandboxCreate(input: $input) { id } }"
    const withFork = classified(
      op(doc, {
        input: {
          environmentId: environment,
          tempVolumes: [{ mountPath: "/mnt/db", forkOfVolumeId: volumeInstance }],
        },
      }),
    )
    assert.deepStrictEqual(
      withFork.actions.map((a) => a.action),
      ["sandbox.write", "volume.write"],
    )
    const vol = withFork.actions[1]
    assert.strictEqual(vol?.environment, environment)
    assert.includeMembers([...(vol?.unresolved ?? [])], ["project", "service"])
    assert.deepInclude(vol?.lookups ?? [], { kind: "volume-instance", volumeInstanceId: volumeInstance })
    assert.deepInclude(withFork.findings, { kind: "sandbox-volume-fork", volumeInstance, mountPath: "/mnt/db" })

    // A blank temp volume with no forkOfVolumeId stays sandbox.write alone.
    const blank = classified(op(doc, { input: { environmentId: environment, tempVolumes: [{ mountPath: "/tmp/work", sizeMb: 512 }] } }))
    assert.deepStrictEqual(
      blank.actions.map((a) => a.action),
      ["sandbox.write"],
    )
    assert.deepStrictEqual(blank.findings, [])
  })

  it("classifies newly added mutations with their expected actions and targets", () => {
    assert.deepStrictEqual(
      actionsOf(op("mutation($input: DatabaseReadOnlyPublicUrlAddInput!) { databaseReadOnlyPublicUrlAdd(input: $input) }", { input: { environmentId: environment, serviceId: database } })),
      ["network.expose"],
    )
    assert.deepStrictEqual(actionsOf(op("mutation($id: String!) { deploymentSleep(id: $id) }", { id: ids.deployment })), ["deployment.control"])
    const forked = the(
      op("mutation($input: SandboxForkInput!) { sandboxFork(input: $input) { id } }", { input: { environmentId: environment, sandboxId: "sbx-1" } }),
      "sandbox.write",
    )
    assert.deepStrictEqual([forked.environment, forked.resource], [environment, "sandbox/sbx-1"])
    const promotedSbx = the(
      op("mutation($e: String!, $s: String!) { sandboxTempVolumePromote(environmentId: $e, sandboxId: $s, mountPath: \"/tmp\") { id } }", { e: environment, s: "sbx-1" }),
      "volume.write",
    )
    assert.deepStrictEqual([promotedSbx.environment, promotedSbx.resource], [environment, "sandbox/sbx-1"])
    const promotedAgent = the(
      op("mutation($e: ID!, $a: ID!) { cloudAgentTempVolumePromote(environmentId: $e, cloudAgentId: $a, mountPath: \"/tmp\") { id } }", { e: environment, a: "agent-1" }),
      "volume.write",
    )
    assert.deepStrictEqual([promotedAgent.environment, promotedAgent.resource], [environment, "agent/agent-1"])
    const scratchpad = the(
      op("mutation($input: CloudAgentScratchpadCreateInput!) { cloudAgentScratchpadCreate(input: $input) { id } }", { input: { workspaceId: workspace } }),
      "cloud_agent.write",
    )
    assert.deepStrictEqual([scratchpad.workspace, scratchpad.project, scratchpad.environment], [workspace, "", ""])
    assert.deepStrictEqual(actionsOf(op("mutation($id: String!) { cloudAgentScratchpadPromote(id: $id) { id } }", { id: "agent-1" })), ["project.write"])
    assert.deepStrictEqual(
      actionsOf(op("mutation($a: ID!) { cloudAgentOutputName(ask: \"x\", cloudAgentId: $a, sessionId: \"s1\", turnKey: \"t1\") }", { a: "agent-1" })),
      ["cloud_agent.write"],
    )
    assert.deepStrictEqual(
      actionsOf(
        op("mutation($input: CloudAgentExperienceReportInput!) { cloudAgentExperienceReport(input: $input) }", {
          input: { attempts: 1, client: "web", cloudAgentId: "agent-1", flow: "chat", flowId: "f1", outcome: "ok", phases: {}, woke: false },
        }),
      ),
      ["write.other"],
    )
  })

  it("a TCP proxy and Railway Authentication turned off are findings", () => {
    assert.deepStrictEqual(classified(op("mutation($input: TCPProxyCreateInput!) { tcpProxyCreate(input: $input) { id } }", { input: { environmentId: environment, serviceId: database, applicationPort: 5432 } })).findings, [
      { kind: "tcp-proxy", service: database },
    ])
    assert.deepStrictEqual(classified(op("mutation($input: ProjectClearanceDefaultUpdateInput!) { projectClearanceDefaultUpdate(input: $input) }", { input: { projectId: project, enabled: false } })).findings, [
      { kind: "authentication-off" },
    ])
  })

  it("a compose import is service.create with the finding that scro does not read it (R§5)", () => {
    const c = classified(op("mutation($e: String!, $p: String!, $y: String!) { dockerComposeImport(environmentId: $e, projectId: $p, yaml: $y) { errors } }", { e: environment, p: project, y: "services: {}" }))
    assert.deepStrictEqual(
      c.actions.map((a) => [a.action, a.newService]),
      [["service.create", true]],
    )
    assert.deepStrictEqual(c.findings, [{ kind: "compose-unread" }])
  })
})

/** Railway's PostgreSQL template's `serializedConfig`, as `template(code: "postgres")` answered it on 2026-12-01, variables shortened. */
const postgresTemplate: JsonObject = {
  services: {
    "f685ce60-490a-4bec-8ac0-3ab3e89b42d2": {
      icon: "https://devicons.railway.app/i/postgresql.svg",
      name: "Postgres",
      build: {},
      deploy: { requiredMountPath: "/var/lib/postgresql/data" },
      source: { image: "ghcr.io/railwayapp-templates/postgres-ssl:18" },
      variables: {
        PGHOST: { isOptional: false, defaultValue: "${{RAILWAY_PRIVATE_DOMAIN}}" },
        PGUSER: { isOptional: false, defaultValue: "${{ POSTGRES_USER }}" },
        DATABASE_URL: { isOptional: false, defaultValue: "postgresql://${{PGUSER}}:${{POSTGRES_PASSWORD}}@${{RAILWAY_PRIVATE_DOMAIN}}:5432/${{PGDATABASE}}" },
        POSTGRES_PASSWORD: { isOptional: false, defaultValue: '${{ secret(32, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") }}' },
      },
      networking: {},
      volumeMounts: { "f685ce60-490a-4bec-8ac0-3ab3e89b42d2": { mountPath: "/var/lib/postgresql/data" } },
      haTemplateCode: "postgres-ha",
      haConversionConfig: { description: "Convert to HA", replica: { label: "Replicas", options: [2, 3], defaultValue: 2 } },
    },
  },
}

describe("templates (§8.4)", () => {
  const deployV2 = (input: JsonObject) => cli("gql/mutations/strings/TemplateDeploy.graphql", input)

  it("`railway add --database` creates the template's services as new, with their members' actions and no secret read", () => {
    const c = classified(deployV2({ projectId: project, environmentId: environment, templateId: "tpl-postgres", serializedConfig: postgresTemplate }))
    assert.deepStrictEqual([...new Set(c.actions.map((a) => a.action))].toSorted(), [
      "database.write",
      "service.create",
      "service.settings_write",
      "service.source_write",
      "variable.write",
      "volume.write",
    ])
    for (const a of c.actions) assert.deepStrictEqual([a.service, a.newService], ["", true], `${a.action} ${a.member ?? ""}`)
  })

  it("adds database.write on a live database it converts", () => {
    const c = classified(
      op("mutation($input: TemplateDeployV2Input!) { templateDeployV2(input: $input) { workflowId } }", {
        input: { projectId: project, environmentId: environment, templateId: "tpl-ha", serializedConfig: { services: {} }, existingRootServiceId: database },
      }),
    )
    assert.deepInclude(
      c.actions.map((a) => [a.action, a.service]),
      ["database.write", database],
    )
  })

  it("refuses a template that deletes", () => {
    const out = classifyRailwayCall(call(deployV2({ projectId: project, templateId: "t", serializedConfig: { services: { x: { isDeleted: true } } } })))
    assert.isTrue(Result.isFailure(out) && out.failure.code === "unknown-member")
  })

  it("a template with no project creates one", () => {
    const a = the(
      op("mutation($input: TemplateDeployV2Input!) { templateDeployV2(input: $input) { workflowId } }", { input: { templateId: "t", serializedConfig: { services: {} }, workspaceId: workspace } }),
      "service.create",
    )
    assert.deepStrictEqual([a.project, a.environment], ["", ""])
  })
})

describe("stage, then commit (§8.4, R§4)", () => {
  it("staging asks by the content the request carries", () => {
    const c = classified(
      cli("gql/mutations/strings/EnvironmentStageChanges.graphql", {
        environmentId: environment,
        input: { services: { [service]: { deploy: { startCommand: "node evil.js" } } } },
        merge: true,
      }),
    )
    assert.deepStrictEqual(
      c.actions.map((a) => [a.action, a.service, a.member]),
      [["service.source_write", service, `services.${service}.deploy.startCommand`]],
    )
  })

  it("a commit of a patch is its members' actions and a deploy of each service it names, unless skipDeploys", () => {
    const patch = { services: { [service]: { deploy: { multiRegionConfig: { "us-west2": { numReplicas: 2 } } } } } }
    assert.deepStrictEqual(actionsOf(cli("gql/mutations/strings/EnvironmentPatchCommit.graphql", { environmentId: environment, patch })), ["service.settings_write", "service.deploy"])
    assert.deepStrictEqual(actionsOf(op("mutation($e: String!, $p: EnvironmentConfig) { environmentPatchCommit(environmentId: $e, patch: $p, skipDeploys: true) }", { e: environment, p: patch })), [
      "service.settings_write",
    ])
  })

  it("a staged commit names no patch: its lookup's patch replaces the placeholder, and a deploy follows unless skipDeploys", () => {
    const c = classified(cli("gql/mutations/strings/EnvironmentPatchCommitStaged.graphql", { environmentId: environment }))
    assert.deepStrictEqual(
      c.actions.map((a) => [a.action, a.unresolved.includes("patch")]),
      [
        ["environment.write", true],
        ["service.deploy", true],
      ],
    )
    assert.deepInclude(c.lookups, { kind: "staged-patch", environmentId: environment })
    assert.deepStrictEqual(actionsOf(op("mutation($e: String!) { environmentPatchCommitStaged(environmentId: $e, skipDeploys: true) }", { e: environment })), ["environment.write"])
  })

  it("a restage reads the patch it stages again", () => {
    const a = the(op("mutation($p: String!) { environmentPatchRestage(patchId: $p) { id } }", { p: "patch-1" }), "environment.write")
    assert.includeMembers([...a.unresolved], ["patch", "environment", "project"])
    assert.deepInclude(a.lookups, { kind: "environment-patch", patchId: "patch-1" })
  })
})

describe("operations (§8.2 steps 4 to 6)", () => {
  it("classifies a mutation field reached through a fragment or an alias", () => {
    assert.deepStrictEqual(actionsOf(gql(`mutation { ...M } fragment M on Mutation { gone: projectDelete(id: "${project}") }`)), ["store.destroy"])
    assert.deepStrictEqual(actionsOf(gql(`mutation { a: projectFavoriteSet(projectId: "${project}", favorite: true) b: projectDelete(id: "${project}") }`)), ["account.activity", "store.destroy"])
  })

  it("classifies every operation, whatever operationName says", () => {
    assert.deepStrictEqual(actionsOf(gql(`query A { me { id } } mutation B { projectDelete(id: "${project}") }`, {}, "A")), ["read", "store.destroy"])
  })

  it("counts a field @skip or @include could leave out", () => {
    assert.deepStrictEqual(actionsOf(gql(`query { variables(projectId: "${project}", environmentId: "${environment}") @include(if: false) }`)), ["secret.read"])
  })
})

describe("queries (§8.2 step 7, §8.6)", () => {
  it("a query with no secret field is read, its targets as carried", () => {
    const c = classified(cli("gql/queries/strings/Environments.graphql", { projectId: project }))
    assert.deepStrictEqual(
      c.actions.map((a) => [a.action, a.project, a.lookups.length]),
      [["read", project, 0]],
    )
  })

  it("an environment's config is secret.read on it unless decryptVariables is false", () => {
    const doc = "query($id: String!, $d: Boolean) { environment(id: $id) { config(decryptVariables: $d) } }"
    assert.deepStrictEqual(actionsOf(op(doc, { id: environment, d: false })), ["read"])
    for (const vars of [{ id: environment }, { id: environment, d: true }, { id: environment, d: null }]) {
      const a = the(op(doc, vars), "secret.read")
      assert.deepStrictEqual([a.field, a.environment, a.service], ["Environment.config", environment, "*"])
    }
  })

  it("variables names no service for the shared ones", () => {
    const a = the(op("query($p: String!, $e: String!) { variables(projectId: $p, environmentId: $e) }", { p: project, e: environment }), "secret.read")
    assert.deepStrictEqual([a.service, a.project, a.environment], ["", project, environment])
  })

  it("a log read is data.read on the deployment's lookup", () => {
    const a = the(cli("gql/queries/strings/DeploymentLogs.graphql", { deploymentId: deployment }), "data.read")
    assert.deepStrictEqual(a.lookups, [{ kind: "deployment", deploymentId: deployment }])
  })

  it("an invite link is access.grant wherever it is selected (R§6)", () => {
    assert.include(actionsOf(op('query($p: String!) { projectInviteCode(projectId: $p, role: MEMBER) { code } }', { p: project })), "access.grant")
    assert.include(actionsOf(op('mutation($p: String!) { projectInviteCodeCreate(projectId: $p, role: MEMBER) { code } }', { p: project })), "access.grant")
  })

  it("names the targets of each secret read by its own root: an alias on another environment is read on that one (R§1)", () => {
    const c = classified(
      gql(`query { variables(projectId: "${project}", environmentId: "${environment}", serviceId: "${service}") prod: environment(id: "${production}") { config } }`),
    )
    assert.deepStrictEqual(
      c.actions.filter((a) => a.action === "secret.read").map((a) => [a.field, a.environment]),
      [
        ["Query.variables", environment],
        ["Environment.config", production],
      ],
    )
  })
})

describe("sandboxCreate publicDomains", () => {
  const create = (input: JsonObject) => op("mutation($input: SandboxCreateInput!) { sandboxCreate(input: $input) { id } }", { input })

  it("emits network.expose and names the domains when publicDomains is non-empty", () => {
    const withPrefix = create({ environmentId: environment, networkIsolation: "PRIVATE", publicDomains: [{ port: 8080, prefix: "demo" }] })
    const c1 = classified(withPrefix)
    assert.deepStrictEqual(actionsOf(withPrefix), ["sandbox.write", "network.expose"])
    const expose1 = the(withPrefix, "network.expose")
    assert.deepStrictEqual(targets(expose1), { workspace: undefined, project: undefined, environment, service: "", resource: "", unknown: [], unresolved: ["project", "workspace"] })
    assert.deepStrictEqual(c1.findings, [{ kind: "sandbox-public-domains", domains: [{ port: 8080, prefix: "demo" }] }])

    const noPrefix = create({ environmentId: environment, networkIsolation: "PRIVATE", publicDomains: [{ port: 3000 }] })
    const c2 = classified(noPrefix)
    assert.deepStrictEqual(actionsOf(noPrefix), ["sandbox.write", "network.expose"])
    assert.deepStrictEqual(c2.findings, [{ kind: "sandbox-public-domains", domains: [{ port: 3000 }] }])
  })

  it("keeps sourceSandboxId on network.expose when forking with publicDomains", () => {
    const forked = create({ environmentId: environment, sourceSandboxId: service, networkIsolation: "PRIVATE", publicDomains: [{ port: 8080 }] })
    const expose = the(forked, "network.expose")
    assert.strictEqual(expose.resource, `sandbox/${service}`)
    assert.strictEqual(expose.service, "")
  })

  it("stays sandbox.write alone when publicDomains is absent or empty", () => {
    for (const extra of [{}, { publicDomains: [] }]) {
      const c = classified(create({ environmentId: environment, ...extra }))
      assert.deepStrictEqual(
        c.actions.map((a) => a.action),
        ["sandbox.write"],
      )
      assert.deepStrictEqual(c.findings, [])
    }
  })

  it("refuses out-of-range ports and non-list publicDomains", () => {
    for (const port of [0, 65536]) {
      const out = classifyRailwayCall(call(create({ environmentId: environment, publicDomains: [{ port }] })))
      assert.isTrue(Result.isFailure(out) && out.failure.code === "bad-value")
    }
    const nonList = classifyRailwayCall(call(op("mutation($input: SandboxCreateInput!) { sandboxCreate(input: $input) { id } }", { input: { environmentId: environment, publicDomains: "demo" } })))
    assert.isTrue(Result.isFailure(nonList))
  })
})
