# Railway gate design review, 2026-12-01

Kept as written. Paths under `scratchpad/` were the reviewer's working files and are not kept; the design (`docs/design/railway.md`) says what each finding changed.

Reviewed: `docs/design/railway.md` at `c8086683` (cited as RW§), against `docs/design/cloudflare.md` (CF§), its review `docs/reviews/cloudflare-gate-design-2026-11-28.md`, `gate/AGENTS.md`, `proxy/docs/seam.md` §1 and §2, and the GitHub GraphQL classifier (`gate/packages/core/src/github/classify/graphql.ts`, `index.ts`, `canonical.ts`, `hostile.test.ts`).

"Verified" means read or run this session:

- the Railway CLI v5.76.2 source in `scratchpad/src/railway-cli/` (paths below are relative to its `src/`);
- the live schema `scratchpad/schema/introspect.json`, read with `python3 -I` and loaded into graphql-js 17.1.0 (the version `gate/packages/core/package.json` pins) with `bun`; scripts in `scratchpad/review-tools/` (`sch.py`, `validate.mjs`, `walkcli.mjs`, `traverse.mjs`, `dos.mjs`, `expand.mjs`, `schemaerr.mjs`);
- Railway's `EnvironmentConfig` JSON Schema, downloaded this session from `https://backboard.railway.com/schema/environment.schema.json` to `scratchpad/dl-envschema/environment.schema.json` (sha256 `714b448f…4b57`, 23,969 bytes);
- the Railway docs copies in the selfhost-guides scratchpad (`integrations_api.md`, `variables_reference.md`, `builds_dockerfiles.md`, `volumes_backups.md`, `volumes_reference.md`);
- [Railpack's environment variables page](https://railpack.com/config/environment-variables);
- this repo: `proxy/internal/fetch/fetch.go`, `proxy/internal/proxy/inject.go`, `proxy/internal/presets/setuplines.go`, `scratchpad/probe/log.jsonl`.

"Inference" marks the rest. No request reached Railway's API with a token.

**Top findings.** A secret read's target comes from the root's arguments while the selection walks to other environments (R1). Several non-H actions read any variable or run code with every variable (R2). The patch parser's member table is incomplete against Railway's own schema, and one member (`deploy.healthcheckCommand`) skips the H row its twin sits in (R3). The stage-then-commit section describes the wrong CLI flow and leaves the commit unclassified by content (R4).

---

## R1. Secret reads take their targets from the root, but the selection can walk to any environment

**Claim (RW§8.2 step 6, §8.3).** "A field on the secret list anywhere in [the selection] makes the query `secret.read` on the targets its arguments name"; lookups name the target of `deployment(id)`, `environment(id)`, `service(id)`. The same walk applies to mutation return selections (RW§8.6).

**Evidence (verified, `traverse.mjs`; every document below validates against the live schema).**

- `query { service(id: "svc-staging") { project { environments { edges { node { config(decryptVariables: true) } } } } } }` — `Service.project`, `Project.environments`, `Environment.config`.
- `query { environment(id: "e-fork") { sourceEnvironment { config(decryptVariables: true) } } }` — `Environment.sourceEnvironment: Environment`.
- `query { deployment(id: "d") { service { project { baseEnvironment { config } } } } }`.
- `query { variables(projectId: "p", environmentId: "e-staging", serviceId: "s") e2: environment(id: "e-prod") { config } }`.
- `mutation { serviceCreate(input: {projectId: "p", environmentId: "e-staging"}) { project { environments { edges { node { config(decryptVariables: true) } } } } } }`; `environmentCreate(…) { config(decryptVariables: true) }`.
- `me { workspaces { projects { … environments { … config } } } }`.

**Failure.** The lookup names the root's service or environment (staging); the person signed `secret.read` "from now on on this service in this environment" or picked a grant there; the walk reaches production's `Environment.config`, which holds every variable value of every service. If targets are collected per document (all `projectId`/`environmentId`/`serviceId` arguments anywhere), the alias case labels a production read with staging's ids. RW§8.2 does not say whether targets are per document, per root field, or per secret field.

**Fix.**

- A secret-list field's targets are those of the object it sits on, not of the root. Every edge that can lead to another project, environment or service (`project`, `environments`, `sourceEnvironment`, `baseEnvironment`, `service`, `serviceInstances`, `services`, `deployments`, `workspace(s)`, `projects`, `me`, `team`, `volume`) makes the target unknown, which matches only `*` in an `allow` rule and is unreviewable in an ask.
- Simpler and enough for the CLI: deny a secret-list field reached through any object edge. Every secret read the CLI makes is a root field or one hop under a root that names its target by argument (`walkcli.mjs`: `variables`, `variablesForServiceDeployment`, `bucketS3Credentials` at the root; `environment(id){config}`, `environmentStagedChanges{patch}` one hop down).
- Mutation return selections get the same rule; a secret-list field in a mutation's return selection is denied outright, since no CLI document selects one (`walkcli.mjs` found none under `mutations/strings`).
- `decisions.test.ts` holds the documents above as hostile cases.

## R2. Non-H actions that read any variable, or run code with every variable

`gate/AGENTS.md`: "Give any other dangerous action `deny` or `ask` by default. A signed rule may allow it, and the policy page shows its loophole warning." RW§8.5 makes these `ask` without H, so an agent proposal can make them `allow`, and RW§8.6 gives none of them a loophole warning.

**Evidence and failure.**

- **`variable.write` runs code.** A service variable is the process environment. This repo already lists the names that "make a shell, git, the dynamic loader or an interpreter run a file or a command": `refusedEnvNames` in `proxy/internal/presets/setuplines.go` (C204), with `NODE_OPTIONS`, `LD_PRELOAD`, `PERL5OPT`, `RUBYOPT`, `PYTHONPATH`, `BASH_ENV`. Railway also reads `RAILWAY_DOCKERFILE_PATH` from service variables to pick the Dockerfile (verified, `builds_dockerfiles.md`, `variables_reference.md`), and Railpack takes `RAILPACK_START_CMD`, `RAILPACK_BUILD_CMD`, `RAILPACK_INSTALL_CMD` (verified on railpack.com; that Railway passes service variables to Railpack as `--env` is inference). `VariableUpsertInput.skipDeploys` and `VariableCollectionUpsertInput.skipDeploys` default to `false` (schema), so the write redeploys at once. So a `variable.write` rule equals `service.source_write` plus `service.deploy` (both H): new code runs with every variable of the service.
- **A reference copies a secret.** A value `${{Postgres.DATABASE_URL}}` or `${{shared.X}}` renders another service's secret into this one. RW§8.6 lists it only as a finding.
- **`sandbox.write` plus `sandbox.exec` read any variable.** `SandboxCreateInput.variables`: "Values may contain Railway variable references (e.g. `${{shared.FOO}}`, `${{ServiceName.BAR}}`), resolved at create time." `sandboxExec` returns `SandboxExecResult.stdout` (schema, verified). `sandboxCreate(variables: {X: "${{Postgres.DATABASE_URL}}"})` then `sandboxExec(command: "printenv X")`: both non-H, `1 h, 20` and `1 h, 100`.
- **`service.create` deploys chosen code with chosen variables, in more environments than the target says.** `ServiceCreateInput` takes `source.image`, `variables` (references allowed) and `registryCredentials`; its `environmentId` description: "If the specified environment is a fork, the service will only be created in it. Otherwise it will created in all environments that are not forks" (schema). `templateDeployV2` takes a client-built `serializedConfig` (any images, commands, variables). `cloudAgentCreate` and `cloudAgentFork` take `variables: JSON`.
- **`environment.write` with `sourceEnvironmentId`** copies "all of the services, volumes, configuration, and variables" (`EnvironmentCreateInput`). A secret read or deploy in the copy then shows an environment the agent named.
- **`sharedVariableConfigure`** `enabledServiceIds` hands shared variables to those services' code.
- **`project.write`** `projectUpdate` with `prDeploys`, `botPrEnvironments: true` or `baseEnvironmentId` makes every pull request from a workspace member, and with `botPrEnvironments` every GitHub bot's, deploy its branch into a temporary environment built from the base (`ProjectUpdateInput`, schema; `environments.md` "PR environments", "Bot PR environments"). That those environments carry the base's variables is inference.

**Fix.**

- Mark `variable.write`, `service.create`, `sandbox.write`, `sandbox.exec` H, with loophole warnings: "a variable can change the code the service runs (`NODE_OPTIONS`, `RAILPACK_START_CMD`, `RAILWAY_DOCKERFILE_PATH`) and that code reads every variable of the service"; "a sandbox command can print any variable a reference names".
- Any written value containing `${{` adds `secret.read` (H) on the referenced service or shared variables, with the reference shown. This covers `variableUpsert`, `variableCollectionUpsert`, `serviceCreate.variables`, `sandboxCreate.variables`, `cloudAgentCreate`/`Fork.variables`, patch `variables`, `serializedConfig`.
- `environmentCreate` with `sourceEnvironmentId`, `sharedVariableConfigure` with a non-empty `enabledServiceIds`, and `projectUpdate` setting `prDeploys`, `botPrEnvironments` or `baseEnvironmentId` move to H rows.
- `serviceCreate` without a fork `environmentId` targets environment `*`.
- This raises friction on ordinary `railway variables --set`; see R16 for the owner question.

## R3. The patch parser's member table does not match Railway's `EnvironmentConfig` schema

**Claim (RW§8.4).** A member table, with "any other member | `write.other:environmentPatch.{member}`" and, two lines later, "A kind or member the parser does not know is denied." The scalar's JSON Schema is "not fetched".

**Evidence (verified, `dl-envschema/environment.schema.json`).**

- Top level: `services`, `sharedVariables`, `volumes`, `buckets`, `groups`, `privateNetworkDisabled`, `degraded`, `stopServices` (array of strings). RW§8.4 has no row for `groups`, `degraded` or `stopServices`.
- Service entry: `source`, `networking`, `exposure`, `variables`, `build`, `deploy`, `configFile`, `tracing`, `cdn`, `website`, `volumeMounts`, `isDeleted`, `isCreated`, `parentServiceId`, `groupId`, `clusterRole`, `haTemplateCode`, `revertsToTemplateCode`, `haConversionConfig`, `haActiveVariable`, `clusterWiring`, `replicaConfig`, `clusterDisplay`. No row for `exposure` (a map of entries that carry `variables.{name}.value`), `tracing`, `cdn`, `website` or the cluster members. The CLI's managed-database verbs send `parentServiceId`, `clusterRole`, `groupId`, `haTemplateCode`, `clusterWiring` (`controllers/config/environment.rs` `ServiceInstance`).
- `deploy.healthcheckCommand`: "Single-line command executed inside the container for EXEC healthchecks"; `deploy.healthcheckType` takes `EXEC`. RW§8.4 sends every `deploy.*` but `startCommand`, `preDeployCommand`, `registryCredentials` to `service.settings_write` (not H), while RW§8.5 puts `serviceInstanceUpdate`'s `healthcheckCommand` in `service.source_write` (H). The patch route runs a command in the container with every variable, past H.
- Volume entry: `forkFromBaseEnvironment` (copies a volume's data from the base environment, inference from the name), `region`, `allowOnlineResize`, `alerts`.
- `sharedVariables.{name}.encryptedValue`: "Should only be used on the backend when storing the patch."
- `additionalProperties` is unrestricted on `source`, `autoUpdates`, `build`, `deploy` and `clusterWiring`, so Railway may accept members its schema does not list there.
- `null` is allowed on every entry (`services.{id}: null`, `volumes.{id}: null`, `volumeMounts.{id}: null`); what a `null` entry does is not specified (inference: delete or detach).
- **Non-object values.** GitHub's `mutationField` does `rule.classify(isJsonObject(input) ? input : {}, name)` (`graphql.ts`). Copied for a patch, a patch sent as a JSON string reads as `{}`, so no member action. Whether Railway's `EnvironmentConfig`, `EnvironmentVariables`, `SerializedTemplateConfig` or `JSON` scalars parse a string value is unverified (inference); if they do, the whole patch is invisible to the gate.

**Fix.**

- Vendor `environment.schema.json` with the GraphQL schema (date and SHA-256), generate the member list from it, and have the weekly model job diff it.
- Every member the vendored schema lists gets a row or a reviewed reason. `deploy.healthcheckCommand` and `healthcheckType: EXEC` join `service.source_write`. `stopServices` is `deployment.control` on each service. `exposure` and `encryptedValue` are denied until someone learns what they do. `forkFromBaseEnvironment: true` is a data copy from the base environment and gets the base's targets. Any member the vendored schema lacks is denied, which also settles the contradiction.
- A `null` entry under `services`, `volumes`, `buckets`, `volumeMounts` or `groups` is read as a delete (`volumes`/`buckets`: `store.destroy`) or refused.
- A patch, change set, `serializedConfig`, `variables` map or `input: JSON` that is not a JSON object is denied, never read as empty.

## R4. Stage then commit: the wrong CLI flow, and the commit is not classified by what it commits

**Claim (RW§8.4).** "`railway add --database` stages a patch, then sends `environmentPatchCommitStaged` … Staging is what writes, so it asks by content. The commit is `service.deploy` of the staged patch … The stage's approval preselects a grant on `service.deploy` for that environment, 15 min and 1 use."

**Evidence (verified).**

- `railway add --database` sends one `templateDeployV2` with no `stageOnly` (`commands/add.rs` → `commands/deploy.rs` `fetch_and_create`, `gql/mutations/strings/TemplateDeploy.graphql`), then polls `workflowStatus`. No stage, no commit.
- The stage-then-commit callers are the managed-database verbs, cluster scale and outbound networking: `controllers/template_apply.rs` (`apply_composable_template` → `templateDeployV2` with `stageOnly: true`, `revert_template` → `templateRevert` with `stageOnly: true`, `stage_and_commit_patch` → `environmentStageChanges` with `merge: true`, then `commit_staged_patch` → `environmentPatchCommitStaged`), `controllers/cluster_scale.rs`.
- In two of them the staged content is generated server-side: `templateRevert` "using template metadata to derive variables to remove", and `dockerComposeImport(…, skipStagingPatch, yaml)` stages unless told not to (schema). The comment on `commit_staged_patch`: the commit "starts a `commitPatchToEnvironment` workflow … creating and DELETING services (e.g. tearing down every member of a reverted HA cluster)".
- `environmentStageChanges(environmentId, input, merge)` "Sets the staged patch"; the CLI passes `merge: true`, and `warn_if_preexisting_staged_changes` warns that changes already staged get committed too. `environmentPatchCommitStaged(commitMessage, environmentId, skipDeploys)` names no patch, patch id or etag (schema), while `environmentApplyChangeSet` takes `baseConfigEtag`.
- The lookup RW§8.3 names, `environmentStagedChanges{patch}`, selects `EnvironmentPatch.patch(decryptVariables)`; RW§15 does not know what absent means.

**Failure.**

- Asking at staging misses server-generated staging (`templateRevert`, `dockerComposeImport`, `templateDeployV2` with `stageOnly`).
- The preselected commit grant, or any signed `service.deploy` rule on the environment, commits whatever is staged at forwarding time: the person's own pending dashboard changes, another agent's, or a volume delete someone staged for review. A `store.destroy` member then lands without the lock.
- The lookup returns variable values to the gate and, through a persisted query the seam does not check (`seam.md` §2: "The proxy process does not parse GraphQL and does not check variables"), to whoever holds the seam secret.

**Fix.**

- Fix the CLI flow in RW§8.4 and RW§10's fake: `add --database` is `templateDeployV2`; the stage-then-commit flow is `railway postgres|mysql|… ha|pool|pitr`, `scale` on clusters, outbound networking.
- Classify `environmentPatchCommitStaged` as the actions of the looked-up staged patch (R3's table), plus `service.deploy` unless `skipDeploys: true`. A locked member in it denies the commit. Keep staging asking by content where the request carries it.
- The persisted lookup writes `decryptVariables: false` as a literal, never a variable, and the presenter shows names only.
- State the residual race (staged patch changes between the gate's lookup and Railway's commit) as accepted, or ask Railway for an etag on the commit.

## R5. Action-table rows to recheck against the schema

Each is verified against the field's schema description; the consequence is inference where marked.

- `serviceKindUpdate` (`service.settings_write`): "Makes an ordinary service a Website … and redeploys it in every environment where it has a deployment." It is a `service.deploy` on environment `*`.
- `volumeInstanceBackupRestore(replicaServiceIds, volumeInstanceBackupId, volumeInstanceId, wipeServiceIds)`. RW§8.5 says "a new volume; the old one stays unmounted", which the docs say of the dashboard restore (`volumes_backups.md`). `wipeServiceIds` is unexplained; the action draft listed it as a finding and the design dropped it. Until known, a non-empty `wipeServiceIds` is `store.destroy` (inference: it wipes those services' volumes).
- `templateDeployV2` (`service.create`): `existingRootServiceId` is "An existing database service to convert" and `stageOnly` stages for a later commit. A conversion is at least `database.write`; its `serializedConfig` needs R3's parse.
- `dockerComposeImport` (`service.create`): the compose YAML picks images, commands and environment; the gate reads none of it. Parse it or make it H.
- `environmentPreviewChangeSet` (`read`, allow) answers `ChangeSetPreview.changeSet`, `.diagnostics`, `.effects`, all `JSON`. Whether a variable change's effect shows the old value is unknown (inference); fail-closed puts it in `secret.read` until the dogfood shows the answer.
- `cloudAgentHarnessToken`: "Mint a short-lived (5m) JWT for the agent's harness WebSocket." `generateShellToken`: "Creates a short-lived (5-minute) token for opening a shell, file, or network session." "Locking an action" locks an action whose purpose is minting a token that works without the proxy. RW§8.5 keeps both out of the lock on the C31 and CF registry precedent; the CF precedent rested on `wrangler deploy` needing the credential, and no ordinary agent command needs `cloudAgentHarnessToken` (the CLI uses `generateShellToken` only with `kind: "sandbox"`, `commands/sandbox.rs` `mint_shell_token`). An owner call (R16).
- `jobApplicationCreate(input, resume: Upload)` (`write.other`, ask): files a job application under the person's account. Deny, as `user.write`.
- `VariableUpsertInput.skipDeploys` and `VariableCollectionUpsertInput.skipDeploys` default to `false`, and `replace` to `false`: the "`skipDeploys: false` (redeploys)" finding must fire when the member is absent. The classifier applies schema argument and input-field defaults, not only operation-variable defaults (RW§8.2 step 7 names only the latter).

## R6. Opaque scalars: the secret list and its test miss coordinates, and fail-closed is applied unevenly

**Evidence (verified, `sch.py`).** Custom and `JSON` scalars hold arbitrary data: `Deployment.meta`, `DeploymentInstanceExecution.deploymentMeta`, `ServiceInstance.nixpacksPlan`, `ServiceInstance.railpackInfo`, `Template.serializedConfig`, `Template.config`, `DockerComposeImport.patch` (an `EnvironmentConfig`), `NotificationChannel.config`, `NotificationInstance.payload`, `AuditLog.payload`, `Event.payload`, `ProjectHistoryEntry.changes`, `.payload`, `ProjectOperation.changes`, `EdgeConfig.edgeRules`, `Signal.default`, `.rules`, `ChangeSetPreview.*`: 70 output coordinates whose type is one of the schema's 21 non-built-in scalars. `InviteCode.code` is a working invite link (`Query.inviteCode`).

- `NotificationChannel.config`: "Webhook header values are write-only: the read side carries header names with null values." The URL itself is returned; a Slack or Discord webhook URL is a bearer credential (inference). `Query.notificationRules{channels{config}}` is `read`, allow.
- RW§8.6 puts `ApiToken.displayToken` in `secret.read` "until verified", but `AuditLog.payload`, `Event.payload` and the history entries in `data.read` (not H, `1 h, 100`) until verified (RW§15). If they hold values, an agent proposal can allow reading them.
- The `decisions.test.ts` check (type `EnvironmentVariables`, or a name with `token`, `password`, `secret`, `privateKey`, `credentials`, `key`) misses every `JSON`-typed coordinate, `EnvironmentConfig`-typed `DockerComposeImport.patch`, and `InviteCode.code`.
- The CLI selects `Deployment.meta` in `Deployments.graphql` and `EnvironmentInstances.graphql` (`walkcli.mjs`), which `railway status`, `logs` and `down` send, and `Template.serializedConfig` in `TemplateDetail.graphql`. Moving either to `secret.read` would make those commands ask, so they must be settled by evidence.

**Fix.** The test flags every coordinate whose type is a custom scalar or `JSON`, and the word list adds `code`, `url`, `webhook`, `config`, `payload`. Each sits on a list with a reason. Unverified ones start in `secret.read` (H), as `displayToken` does. The dogfood reads `Deployment.meta`, `nixpacksPlan`, a generated template's `serializedConfig`, a notification channel's `config`, an audit payload and a history entry of a variable change, then moves each.

## R7. GraphQL request hygiene is unspecified

RW§8.2 copies CF's classifier shape, but CF reads JSON "whatever its `Content-Type`" (CF§8.3), while the GitHub GraphQL route refuses more.

**Evidence (verified).**

- GitHub's GraphQL route requires `application/json` (`classify/index.ts`: "a GraphQL body must be application/json") and refuses `content-encoding` (`canonical.ts`). `hostile.test.ts` refuses a query string on `/graphql` (`undeclared-query`) and an unknown body member `extensions` (`graphql-body`).
- The proxy forwards `content-encoding` (`proxy/internal/proxy/inject.go` `forwardedHeaders`).
- Railway's error codes `GRAPHQL_PARSE_FAILED`, `GRAPHQL_VALIDATION_FAILED`, `BAD_USER_INPUT` (`integrations_api.md`) are Apollo Server's. Inference: Railway runs Apollo, which enables automatic persisted queries by default, so a body with `extensions.persistedQuery` and no `query` runs a cached document.
- The `up` route takes `serviceId` and `message`; RW§8.2 step 8 reads `serviceId` but says nothing of a repeated `serviceId`, other keys, or the content type.

**Failure.** Each gap lets the gate read one request and Railway run another: a gzip body the gate does not inflate the way the server does, a persisted-query hash, a second `serviceId` the server reads instead of the first (inference about the server in each case).

**Fix.** On `POST /graphql/v2`: `Content-Type: application/json` (charset allowed) only, no `Content-Encoding`, no query string, top-level members `query`, `variables`, `operationName` only. On the `up` route: `Content-Type: application/gzip`, query keys `serviceId` (once, at most) and `message` (once), nothing else. Copy the GitHub hostile cases into the Railway suite.

## R8. Target extraction: implicit "every environment", unchecked ids, and a contradiction on id-only targets

**Evidence (verified, schema descriptions).**

- An absent or null `environmentId` means every environment: `serviceDelete(environmentId, id)`; `volumeInstanceUpdate`: "If no environmentId is provided, all volume instances for the volume will be updated"; `serviceCreate` in all non-fork environments (R2); `serviceKindUpdate` (R5); `egressGateway*` "Set allEnvironments to apply to all of the service's environments". The action draft wrote "(absent: every environment)"; RW§8.3 dropped it.
- A request carries `projectId` and `environmentId` side by side (`VariableUpsertInput`, `CustomDomainCreateInput`, the `up` path). Whether Railway checks the environment belongs to the project is unverified (inference). If it does not, a rule on project P matches a write to another project's environment.
- RW§8.3 says both "those asks show the id and the targets the request carries, and an `allow` rule on a narrower target than `*` cannot match them" and "an ask whose project, environment or service the lookups cannot name is unreviewable and denied". `railway domain` deletes by id alone (`serviceDomainDelete(id)`, `customDomainDelete(id)`, `commands/domain.rs`), as `tcpProxyDelete(id)` and `volumeUpdate(volumeId)` do. Under the second sentence these ordinary commands always fail.
- RW§8.3: "No query names a volume … by id alone." The schema has `Query.adminVolumeInstancesForVolume(volumeId: String!): [VolumeInstance!]!`. It may be admin-only (inference from the name); try it in the dogfood.

**Fix.** Absent environment (or `allEnvironments: true`) is target `*`. Derive the project from the environment (lookup `environment(id){projectId}`, cacheable for life) and deny a request whose `projectId` disagrees, as the GitHub gate's `cross-owner` refusal does. Pick one rule per action for id-only targets: list the actions whose ask shows the id alone (domain, TCP proxy, trigger, notification rule deletes and renames) and keep "unreviewable" for the rest.

## R9. A 1 KB document makes a naive selection walk run for hours

**Evidence (verified, `dos.mjs`, `expand.mjs`).** `fragment F0 on User { id ...F1 ...F1 } … fragment F29 …` (1,285 bytes) passes graphql-js 17.1.0's full validation in 3 ms. A walk that expands each spread where it appears, which tracking each secret field's path (R1) invites, visits 2^(n+1) nodes: 8,388,607 at n=22 in 65 ms, so about 2^41 at n=40, hours. Railway's executor does not blow up: GraphQL's `CollectFields` visits each fragment once per selection set. Full validation itself held at 21 to 36 ms on 64 KiB adversarial documents.

**Failure.** One agent request pins the gate process, which serves every gate.

**Fix.** The walk mirrors `CollectFields`: each fragment name once per selection set, memoised per (fragment, parent type, target context), with a cap on expanded selections (as `rootFields` memoises in `graphql.ts`) and `parse(…, {maxTokens})`.

## R10. The fetch budget RW§8.3 relies on does not exist for GraphQL lookups

**Evidence (verified).**

- `proxy/internal/fetch/fetch.go` spends the budget and writes the audit record only `if req.method == http.MethodGet || onTable`; `seam.md` §2: "A `POST` off the sigv4 host table is neither budgeted nor audited." Every Railway lookup is a `POST /graphql/v2`, so RW§8.3's "Fetch budget 30 a minute" has no mechanism, and RW§14 step 1 lists only the path change.
- Railway's limits: 100 requests an hour on Free, 1,000 on Hobby, 10,000 on Pro, 10 RPS on Hobby (`integrations_api.md`). RW§8.3 cites Hobby and Pro only. The CLI sends `cliEventTrack` twice per command besides its own calls (RW§1, probe log).
- The seam's reason for not budgeting POSTs ("persisted GraphQL documents, which return no file contents") does not fit a staged-patch lookup that may return variable values (R4).

**Failure (inference).** 30 lookups a minute spends a Free plan's hour in under four minutes and a Hobby plan's in about half an hour, after which the person's own CLI and dashboard get `429`. Lookups leave no audit record.

**Fix.** Budget and audit the gate `railway`'s POST fetches, as AWS fetches are, in a new C entry that amends D117 and D118 for this gate, with a per-hour view of the limit. Turn telemetry off (R11). Read `X-RateLimit-Remaining` on lookups and stop at a floor.

## R11. The CLI reports every scro refusal to Railway's analytics

**Evidence (verified).** `scratchpad/probe/log.jsonl`: after `railway whoami`, both `cliEventTrack` calls carry `"errorMessage":"scro: probe answer"`. With RW§7.2's envelope that string holds the action, project, environment and service names, the approval id and the approval URL (the person's gate host). RW§8.5 makes `telemetry.send` `allow`. `telemetry.rs`: `DO_NOT_TRACK` or `RAILWAY_NO_TELEMETRY` turns it off; sends are `let _ =` with a 3 s timeout, so a refusal costs the CLI nothing.

**Fix.** The preset's setup lines set `RAILWAY_NO_TELEMETRY=1`. `telemetry.send` defaults to `deny` with no audit noise beyond a counter, or stays `allow` only if the owner accepts the disclosure (R16).

## R12. `railway up`: empty service, a second tap after a late approval, timeouts, unreadable refusals

**Evidence and failure (verified unless marked).**

- **Empty `serviceId`.** `upload_deploy_tarball` sends `serviceId=` when no service is linked (`service_id.unwrap_or_default()`); `get_or_prompt_service` returns `None` when the project has no service ("backboard will generate one for us", `controllers/service.rs`). That is `railway init` then `railway up`, or any project with no service yet. (With one service, such as a database from `railway add`, the CLI without a terminal stops with "Multiple services found" and needs `--service`.) RW§8.2 step 8 reads the service from the query, so this request has none: unreviewable and denied (RW§8.3), or a `service.deploy` with no service. It is a `service.create` plus `service.deploy` in the environment.
- **Late approval.** RW§8.7: "`railway up` is one request, so its approval preselects nothing … a rerun of `railway up` after `scro wait` asks again unless the person picked 'until …'". The agent gets RW§7.2's message, runs `scro wait`, reruns, and opens a second approval. CF§8.7 solved the same case by opening the deploy's approval with a grant picked. The claim that the gzip differs per run is unverified; with unchanged files the tarball may be identical (inference: `gzp` and `tar` take file metadata, the walk order is the directory's).
- **Timeout.** `seam.md` §1: "The proxy process buffers the full request body before it calls the gate." The CLI's 90 s (`DEFAULT_HTTP_TIMEOUT_SECS`, whole request) covers the upload to the proxy, the 80 s hold, the upload to Railway and Railway's answer. A tarball of tens of MB on a slow link fails even when approved inside the hold.
- **Refusal shape.** `upload_deploy_tarball` prints the JSON `message` only on `400`, the text only on `413`, and otherwise "Failed to upload code with status code N". RW§7.2 keeps the proxy's own refusals (vault locked, token expired) at their statuses, so on this route the agent never sees the `scro:` message.

**Fix.** An empty `serviceId` is `service.create` plus `service.deploy` on the environment, with the new service shown as "new". The `up` approval opens with a grant picked at the row's cap and width `exact` on that project, environment and service, as CF§8.7. The preset's setup lines set `RAILWAY_HTTP_TIMEOUT` (for example 300), and the hold stays under the harness limit (R14). Every refusal on the `up` route answers `400` with `{"message":"scro: …"}`.

## R13. Two Railway credentials on one agent token break the CLI

**Evidence (verified).**

- `SetupLines` writes each credential's placeholder names (`proxy/internal/presets/setuplines.go`), so a token holding both presets exports `RAILWAY_API_TOKEN` and `RAILWAY_TOKEN`. `GQLClient::new_authorized` sends `project-access-token` whenever `RAILWAY_TOKEN` is set (`client.rs`), so every command uses the project token: `railway init`, `list`, `whoami` (the docs: `me` "cannot be used with a workspace or project token") fail.
- `post_graphql_public` sends no credential header (`client.rs` `GQLClient::new_public`); `railway add --database` and `railway deploy -t` use it for `TemplateDetail` (`commands/deploy.rs` `fetch_and_create`). CF§7.1's choice rule, which RW§7.1 adopts: "with none or several carried the request is refused". So with two Railway credentials on the token, `railway add --database` fails before it deploys.

**Fix.** Q1 must decide how the presets coexist: one Railway credential per agent token, or setup lines that export one placeholder name, and a defined answer for a placeholder-less request on `backboard.railway.com` (forward it with no credential, since Railway answers those queries for anyone, or attach the workspace credential). Put both cases in RW§10's joint run.

## R14. An 80 s hold times out commands that ask twice

**Evidence (verified).** Claude Code's `Bash` tool times out at 120 s by default (its tool description). Ordinary commands that ask twice in a row:

- `railway variable delete` reads `variablesForServiceDeployment` (`secret.read`, H) before `variableDelete` (`commands/variable.rs` `delete_variable`, `controllers/variables.rs` `get_service_variables_including_sealed`);
- `railway environment new --duplicate` reads the source config with `decryptVariables: true` (`commands/environment/new.rs`), then creates and commits;
- the managed-database and outbound-networking verbs read `environmentStagedChanges{patch}` with no `decryptVariables` (`EnvironmentStagedChanges.graphql`, `controllers/template_apply.rs`, `controllers/outbound_networking.rs`), which RW§8.6 counts as `secret.read`, then deploy.

Two 80 s holds exceed 120 s; CF's 50 s holds did not.

**Fix.** Hold 50 s as CF§7.5, or skip the hold for the second ask of a command whose first ask was refused. Settle RW§15's `decryptVariables` question first: if absent means redacted (`EnvironmentPatch.variablesRedacted` and `DeploymentSnapshot.variablesRedacted` exist, schema), the staged-changes reads drop to `read`.

## R15. Standing credentials `scro doctor` does not name

**Evidence (verified).**

- `railway ssh` registers a key it finds "in your SSH agent or ~/.ssh/" (`commands/ssh/native.rs` `ensure_ssh_key_impl`), and `railway ssh config` writes `Host railway-*` blocks into `~/.ssh/config` (`commands/ssh/config.rs`). A key registered before scro opens a shell on every service of the workspace, outside the proxy (RW§6 says so but RW§9's doctor does not check it).
- `railway setup` configures `mcp.railway.com` (RW§1). Its OAuth grant lives in the agent harness's MCP store (inference), and the proxy blind-tunnels hosts no credential names (RW§1, `api.github.com`).

**Fix.** `scro doctor` names `Host railway-*` blocks in `~/.ssh/config`, compares local public key fingerprints (files and `ssh-add -L`) with `Query.sshPublicKeys{fingerprint}` read through the proxy, and names a Railway remote MCP server in the harness configs.

## R16. Schema build: graphql-js 17 rejects the live schema

**Evidence (verified, `schemaerr.mjs`).** With graphql 17.1.0, `validateSchema` on the live introspection returns "Interface field Node.id is not deprecated, so implementation field Team.id must not be deprecated", and `validate()` throws on every document. The introspection's `directives` list is empty, so `buildClientSchema` yields a schema with no `@include` or `@skip`; a round trip through `printSchema` and `buildSchema` adds the specified directives back. With `assumeValid`, all 164 CLI documents but `AgentBootstraps.graphql` (the internal endpoint) validate (`validate.mjs`).

**Fix.** The generator normalises the vendored SDL (drops `@deprecated` on `Team.id`, or the `Team` type), states which directives it keeps, and `decisions.test.ts` asserts `validateSchema` is empty and every CLI document of the pinned release validates.

## R17. The owner questions

- **Q2 is nearly moot.** Without a terminal and without `--ci`/`--json`, `railway up` returns right after the upload (`commands/up.rs`); with `--ci` or `--json` a failed subscription falls back to HTTP polling (`poll_deployment_verdict`). Only a TTY's live log stream is lost. Record it as a decision, not a question.
- **Q1 is incomplete** without R13's coexistence rule.
- **Missing questions:**
  - H on `variable.write`, `service.create`, `sandbox.*`, and secret-moving environment and project writes (R2): every `railway variables --set` then needs a tap or a signed rule with a warning.
  - Lock or deny for `generateShellToken` and `cloudAgentHarnessToken`, both token mints by Railway's own descriptions (R5).
  - `telemetry.send`: allow, with the scro message going to Railway, or off (R11).
  - Whether the managed-database verbs (`postgres|mysql … ha|pool|pitr`, HA revert, which deletes cluster members) are in this build's scope (R4).

## R18. Smaller items

- **Deny text.** RW§7.2 forbids `not authorized` in the message, but the message embeds project, environment and service names Railway stores and an agent can rename (`projectUpdate`, `environmentRename`, `serviceUpdate`). A project named "Not Authorized Users" turns every deny into the CLI's login error (`client.rs` `parse_graphql_response` lower-cases and searches the whole message). Quote or sanitize names.
- **64 KiB.** `environment new --duplicate` commits the source's whole config with decrypted values; a large project passes 64 KiB and is denied. Add it to the dogfood.
- **Stale draft.** RW§8.6 drops the draft's `DockerComposeImport.patch` and `InviteCode.code` sinks (`scratchpad/tools/walk.py` `SINK`) without a reason.

# Second review: A1 to A4

Reviewed: `docs/design/railway.md` at `73b1ad95`, by Codex (GPT-6-Astra), read only, against the same CLI source and introspection. Its notes kept as written; the design cites them as A1 to A4.

## A1

§8.4–§8.5 — Direct templateRevert bypasses the deletion checks. The design maps it to database.write, but inspects its generated changes only in the staged flow. Evidence: TemplateRevertInput.stageOnly permits immediate deployment; groupId identifies the group to delete. CLI src/controllers/template_apply.rs::revert_template stages before committing, and src/commands/database/ha.rs describes tearing down template-managed members. Proposed change: require stageOnly: true; deny direct application until its generated deletions can be classified before execution. This is an incomplete first-review fix.

## A2

§8.3–§8.5 — An explicit environment does not always scope serviceCreate. The design assigns * when the environment is absent. Evidence: schema field ServiceCreateInput.environmentId says that a supplied fork limits creation to that fork; otherwise creation affects all non-fork environments. A staging-scoped grant could therefore authorize creation in production. Proposed change: resolve whether the supplied environment is a fork; use * for absent or non-fork environments. This is another incomplete first-review fix.

## A3

§8.5 — cloudAgentFork can dispatch work through the non-H cloud_agent.write action. Evidence: schema argument Mutation.cloudAgentFork.prompt supplies the fork's first message. This performs the work-dispatch function for which cloud_agent.dispatch has H protection and a narrower grant cap. Proposed change: emit cloud_agent.dispatch for a fork carrying a prompt; conservatively apply it to every fork unless a passive case is established.

## A4

§8.1 — "Every document of the pinned CLI release validates" conflicts with the public-schema boundary. Evidence: CLI src/gql/queries/strings/AgentBootstraps.graphql references AgentBootstrap, AgentBootstrapSaveInput, and bootstrap operations absent from the supplied public introspection. src/controllers/agent_bootstrap.rs sends them to /graphql/internal, which §6 deliberately excludes. Proposed change: require validation of documents sent to the supported public endpoint, explicitly excluding internal-endpoint documents.

## Found sound

- Secret and credential controls: the revised secret-selection restrictions, credential-mint locks, request hygiene, and bounded fragment traversal address the reviewed bypass paths.
- Existing-code integration: the design explicitly accounts for the fetch path and budget changes, credential selection, and CLI refusal envelopes needed beyond the current Cloudflare implementation.
