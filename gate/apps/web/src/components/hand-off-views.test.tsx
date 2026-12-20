import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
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
