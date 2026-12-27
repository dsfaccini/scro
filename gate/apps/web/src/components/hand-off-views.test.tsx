import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
import type { GateReview } from "../lib/api"
import { gateEmptyMessage } from "../lib/policy-view"
import { LiftStatus } from "./Lift"
import { ChangesAndSign } from "./ReviewAndSign"

// The views of the hand-off states of step 2 (docs/design/ui-states.md §4.5, §4.6, §5.3).

const noop = () => undefined

describe("a review's sign button through its hand-off", () => {
  const lines = [{ key: "a", text: "tag.push on acme/web: ask → allow", loosens: true, loopholes: [] }]

  it("F13: a review that changes nothing offers Close first, and signing only under a fold", () => {
    const html = renderToStaticMarkup(
      <ChangesAndSign lines={[]} loosens={false} busy={false} signLabel="Sign on the vault page to apply" onSign={noop} onClose={noop} />,
    )
    assert.match(html, /<div class="actions"><button type="button" class="btn btn-primary">Close: no change in effect<\/button><\/div><details class="fold"><summary>Sign it anyway<\/summary>/)
    assert.isBelow(html.indexOf("Sign it anyway"), html.indexOf("Sign on the vault page to apply"))
  })

  it("a review that changes something signs first, with no Close", () => {
    const html = renderToStaticMarkup(
      <ChangesAndSign lines={lines} loosens busy={false} signLabel="Sign on the vault page" onSign={noop} onClose={noop} />,
    )
    assert.include(html, ">Sign on the vault page</button>")
    assert.notInclude(html, "Close: no change in effect")
  })

  it("once handed off, says to sign on the vault page and close it, offers it again and a read, and shows a failure at the button", () => {
    const html = renderToStaticMarkup(
      <ChangesAndSign lines={lines} loosens busy={false} signLabel="Sign on the vault page" onSign={noop} handedOff onCheck={noop} />,
    )
    assert.include(html, "Sign on the vault page, then close it. This page updates itself.")
    assert.include(html, ">Open the vault page again</button>")
    assert.include(html, ">Check again</button>")
    const failed = renderToStaticMarkup(
      <ChangesAndSign lines={lines} loosens busy={false} signLabel="Sign on the vault page" onSign={noop} error="scro did not answer." />,
    )
    assert.isBelow(failed.indexOf("Sign on the vault page</button>"), failed.indexOf("scro did not answer."))
  })

  it("#158/#159: empty-diff reviews distinguish matches-in-force, shadowed rules (with fix), and first-ever signing", () => {
    const matchesV2: GateReview = { loosens: false, tooLarge: false, lines: [], ruleWarnings: [], emptyReason: "matches_in_force" }
    const v2Html = renderToStaticMarkup(
      <ChangesAndSign
        lines={[]}
        loosens={false}
        empty={gateEmptyMessage("Fly.io", 2, matchesV2)}
        busy={false}
        signLabel="Sign on the vault page"
        onSign={noop}
        onClose={noop}
      />,
    )
    assert.include(v2Html, "No change in effect: matches policy version 2 already in force.")
    assert.include(v2Html, "Close: no change in effect")

    const firstSignHtml = renderToStaticMarkup(
      <ChangesAndSign
        lines={[]}
        loosens={false}
        empty={gateEmptyMessage("Fly.io", null, matchesV2)}
        allowPrimarySignWhenEmpty
        busy={false}
        signLabel="Sign on the vault page"
        onSign={noop}
        onClose={noop}
      />,
    )
    assert.include(firstSignHtml, "No change in effect: matches the Fly.io defaults already in force. Sign to record version 1.")
    assert.include(firstSignHtml, ">Sign on the vault page</button>")
    assert.notInclude(firstSignHtml, "Sign it anyway")

    const shadowed: GateReview = {
      loosens: false,
      tooLarge: false,
      lines: [],
      ruleWarnings: [],
      emptyReason: "shadowed",
      shadowWarnings: [
        {
          rule: 0,
          ruleText: "allow read on account acc1, agent A",
          shadowedBy: 1,
          shadowedByText: "deny read on account *, resource *, agent A",
          addFields: [{ field: "resource", value: "*" }],
          message: 'Never takes effect: shadowed by deny read on account *, resource *, agent A (rule 2). An omitted field ranks below "*"; add "resource": "*" to this allow rule.',
        },
      ],
    }
    const shadowedHtml = renderToStaticMarkup(
      <ChangesAndSign
        lines={[]}
        loosens={false}
        empty={gateEmptyMessage("Cloudflare", 1, shadowed)}
        shadowWarnings={shadowed.shadowWarnings}
        busy={false}
        signLabel="Sign on the vault page"
        onSign={noop}
        onClose={noop}
      />,
    )
    assert.include(shadowedHtml, "No change in effect: new or edited rules never take effect because existing rules shadow them.")
    assert.include(shadowedHtml, "Rule 1 never takes effect:")
    assert.include(shadowedHtml, "<p>Shadowed by deny read on account *, resource *, agent A")
    assert.notInclude(shadowedHtml, "<p>Never takes effect:")
    assert.include(shadowedHtml, "&quot;resource&quot;: &quot;*&quot;")
  })
})

describe("a lift's status (ui-states §4.6)", () => {
  it("says nothing until a hand-off, what to do while handed off, and that it lifted", () => {
    assert.strictEqual(renderToStaticMarkup(<LiftStatus lift={{ _tag: "Blocked", error: null }} onCheck={noop} />), "")
    assert.include(renderToStaticMarkup(<LiftStatus lift={{ _tag: "Blocked", error: "no vault page address" }} onCheck={noop} />), "no vault page address")
    const handedOff = renderToStaticMarkup(<LiftStatus lift={{ _tag: "HandedOff", target: { _tag: "Block", agentId: "laptop" }, at: 1 }} onCheck={noop} />)
    assert.include(handedOff, "Unblock on the vault page, then close it. This page updates itself.")
    assert.include(handedOff, ">Check again</button>")
    assert.include(
      renderToStaticMarkup(<LiftStatus lift={{ _tag: "Lifted", target: { _tag: "Freeze", prRepo: "octo/hello", pr: 12, frozenAt: 1, branch: "fix" } }} onCheck={noop} />),
      "<code>fix</code> is unfrozen.",
    )
  })
})
