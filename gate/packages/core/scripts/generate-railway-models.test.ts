/**
 * The weekly Railway model job's report (`docs/design/railway.md` §8.1): the
 * pinned schema against a copy with hand-made changes. `decisions.test.ts`
 * runs the same checks on the vendored model.
 */
import { assert, describe, it } from "@effect/vitest"
import { buildASTSchema, type DocumentNode, type FieldDefinitionNode, type InputValueDefinitionNode, Kind, parse, visit } from "graphql"
import type { PatchMember } from "../src/railway/model"
import { railwayModel } from "../src/railway/models.gen"
import { railwaySchema } from "../src/railway/schema"
import { checks, type LiveRailwayModel, type RailwayModelView, upkeepReport } from "./generate-railway-models"

const pinned: RailwayModelView = { schema: railwaySchema, patchMembers: railwayModel.patchMembers }

const live = (schema: DocumentNode, patchMembers: ReadonlyArray<PatchMember>, problems: ReadonlyArray<string> = []): LiveRailwayModel => ({
  schema: buildASTSchema(schema),
  patchMembers,
  schemaSha256: "a".repeat(64),
  environmentSchemaSha256: "b".repeat(64),
  problems,
})

/** The field definitions of `type X { … }`. */
const fields = (sdl: string): ReadonlyArray<FieldDefinitionNode> =>
  parse(`type X { ${sdl} }`).definitions.flatMap((d) => (d.kind === Kind.OBJECT_TYPE_DEFINITION ? (d.fields ?? []) : []))

/** The input value definitions of `input X { … }`. */
const inputFields = (sdl: string): ReadonlyArray<InputValueDefinitionNode> =>
  parse(`input X { ${sdl} }`).definitions.flatMap((d) => (d.kind === Kind.INPUT_OBJECT_TYPE_DEFINITION ? (d.fields ?? []) : []))

const pinnedDocument = parse(railwayModel.sdl)

/** The pinned schema with a mutation added, one removed, an input field added, a default and an enum (of three mutations' inputs) changed, and two flagged fields added. */
const changed: DocumentNode = (() => {
  const edited = visit(pinnedDocument, {
    ObjectTypeDefinition: (n) => {
      const all = n.fields ?? []
      if (n.name.value === "Mutation") {
        return { ...n, fields: [...all.filter((f) => f.name.value !== "projectFavoriteSet"), ...fields("widgetTokenCreate(input: WidgetTokenCreateInput!): String!")] }
      }
      if (n.name.value === "Query") return { ...n, fields: [...all, ...fields("widgetLogs(environmentId: String!): JSON")] }
      if (n.name.value === "Service") return { ...n, fields: [...all, ...fields("webhookSecret: String")] }
      return undefined
    },
    InputObjectTypeDefinition: (n) => {
      if (n.name.value !== "VariableUpsertInput") return undefined
      const kept = (n.fields ?? []).filter((f) => f.name.value !== "skipDeploys")
      return { ...n, fields: [...kept, ...inputFields("sealed: Boolean\nskipDeploys: Boolean = true")] }
    },
    EnumTypeDefinition: (n) => {
      if (n.name.value !== "ServiceKind") return undefined
      return { ...n, values: [...(n.values ?? []), { kind: Kind.ENUM_VALUE_DEFINITION, name: { kind: Kind.NAME, value: "FUNCTION" } }] }
    },
  })
  return { ...edited, definitions: [...edited.definitions, ...parse("input WidgetTokenCreateInput { name: String projectId: String! }").definitions] }
})()

const changedMembers: ReadonlyArray<PatchMember> = [
  ...railwayModel.patchMembers.filter(([path]) => path !== "privateNetworkDisabled").map(([path, shape]): PatchMember => [path, path === "services.*.cdn" ? "map" : shape]),
  ["services.*.deploy.gpu", "value"],
]

describe("the checks of decisions.test.ts", () => {
  for (const [name, check] of Object.entries(checks)) {
    it(`${name} passes at the pin`, () => {
      assert.deepStrictEqual(check(pinned), [])
    })
  }
})

describe("the report", () => {
  it("lists the new, changed and removed fields and members with where each lands, then the checks that fail", () => {
    const report = upkeepReport({ pin: railwayModel.schema, pinned, live: live(changed, changedMembers) })
    const flagged = "- Action: unplaced; the test flags it, so `decisions.test.ts` fails until the secret list or the reviewed list places it"
    assert.strictEqual(
      report,
      [
        `## Railway schema: pin ${railwayModel.schema.date} to schema aaaaaaaa, environment schema bbbbbbbb`,
        "",
        `Written by \`gate/packages/core/scripts/generate-railway-models.ts --diff\` from the live schema of \`https://backboard.railway.com/graphql/v2\`, introspected with no token and normalised as the vendored copy is (SHA-256 \`${"a".repeat(64)}\`), and the live \`https://backboard.railway.com/schema/environment.schema.json\` (SHA-256 \`${"b".repeat(64)}\`), against the pin of ${railwayModel.schema.date} in \`vendor/railway/pin.json\`. Until the pin bump the gate denies every field, argument and patch member the vendored copies lack. Each entry names where it lands after the bump, by \`mutation-actions.ts\`, \`secrets.ts\` and \`patch.ts\` as they are now.`,
        "",
        "Mutations: 1 new, 4 changed, 1 removed. Queries: 1 new, 0 changed, 0 removed. Secret-bearing fields: 1 new, 0 changed, 0 removed. Patch members: 1 new, 1 changed, 1 removed.",
        "",
        "### Mutations",
        "",
        "#### Changed: `projectCreate`",
        "",
        "- Row: `project.write`",
        "- Changed `input.repo.kind`: `ServiceKind (WEBSITE | FUNCTION)`, was `ServiceKind (WEBSITE)`",
        "",
        "#### Removed: `projectFavoriteSet`",
        "",
        "- Row: `account.activity`",
        "- Answer at the pin: `Boolean!`",
        "",
        "#### Changed: `serviceCreate`",
        "",
        "- Row: `service.create`, reader `service-create`",
        "- Changed `input.kind`: `ServiceKind (WEBSITE | FUNCTION)`, was `ServiceKind (WEBSITE)`",
        "",
        "#### Changed: `serviceKindUpdate`",
        "",
        "- Row: `service.deploy`",
        "- Changed `input.kind`: `ServiceKind (WEBSITE | FUNCTION)`, was `ServiceKind (WEBSITE)`",
        "",
        "#### Changed: `variableUpsert`",
        "",
        "- Row: `variable.write`, reader `variables`",
        "- Added `input.sealed: Boolean`",
        "- Changed `input.skipDeploys`: `Boolean = true`, was `Boolean = false`",
        "",
        "#### New: `widgetTokenCreate`",
        "",
        "- Row: none (denied)",
        "- Answer: `String!`",
        "- `input: WidgetTokenCreateInput!`",
        "- `input.name: String`",
        "- `input.projectId: String!`",
        "",
        "### Queries",
        "",
        "#### New: `Query.widgetLogs`",
        "",
        flagged,
        "- Answer: `JSON`",
        "- `environmentId: String!`",
        "",
        "### Secret-bearing fields",
        "",
        "#### New: `Service.webhookSecret`",
        "",
        flagged,
        "- Answer: `String`",
        "",
        "### Patch members",
        "",
        "#### New",
        "",
        "- `services.*.deploy.gpu` (value): unplaced",
        "",
        "#### Changed",
        "",
        "- `services.*.cdn`: map, was object; row `services.*.cdn`, `service.settings_write`",
        "",
        "#### Removed",
        "",
        "- `privateNetworkDisabled` (value): row `privateNetworkDisabled`, `network.write`",
        "",
        "### Checks of `decisions.test.ts` on the live model",
        "",
        "These fail until the pin bump decides them:",
        "",
        "- `mutationsWithoutRow`:",
        "  - `widgetTokenCreate`",
        "- `rowsWithoutMutation`:",
        "  - `projectFavoriteSet`",
        "- `unplacedSecretFields`:",
        "  - `Query.widgetLogs`",
        "  - `Service.webhookSecret`",
        "- `unplacedPatchMembers`:",
        "  - `services.*.deploy.gpu`",
        "- `patchRowsWithoutMember`:",
        "  - `privateNetworkDisabled`",
        "",
      ].join("\n"),
    )
  })

  it("is undefined when nothing changed", () => {
    assert.isUndefined(upkeepReport({ pin: railwayModel.schema, pinned, live: live(pinnedDocument, railwayModel.patchMembers) }))
  })

  it("is undefined when only descriptions and deprecations changed", () => {
    const reworded = visit(pinnedDocument, {
      FieldDefinition: (n) =>
        n.name.value === "variableUpsert"
          ? {
              ...n,
              description: { kind: Kind.STRING, value: "Reworded." },
              directives: [{ kind: Kind.DIRECTIVE, name: { kind: Kind.NAME, value: "deprecated" } }],
            }
          : undefined,
    })
    assert.isUndefined(upkeepReport({ pin: railwayModel.schema, pinned, live: live(reworded, railwayModel.patchMembers) }))
  })

  it("names the normalisation's problems when nothing else changed", () => {
    const problem = "the normalised schema: Interface field Node.id is not deprecated, so implementation field Team.id must not be deprecated."
    const report = upkeepReport({ pin: railwayModel.schema, pinned, live: live(pinnedDocument, railwayModel.patchMembers, [problem]) }) ?? ""
    assert.include(report, "Mutations: 0 new, 0 changed, 0 removed.")
    assert.include(report, `- \`normalisation\`:\n  - \`${problem}\`\n`)
  })

  it("keeps a backtick or a line break in a name inside its code span", () => {
    const report = upkeepReport({ pin: railwayModel.schema, pinned, live: live(pinnedDocument, [...railwayModel.patchMembers, ["services.*.a`b\nc", "value"]]) }) ?? ""
    assert.include(report, "- `services.*.a'b?c` (value): unplaced\n")
  })
})
