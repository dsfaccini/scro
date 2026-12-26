import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { readFileSync } from "node:fs"
import { credentialHref, httpVaultUrl, machineFragment, returnMember, signInFragment, vaultHref } from "./client"
import { R21SignInStarted } from "./device-proof"

describe("a hand-off's return path (R8, docs/design/ui-states.md §3)", () => {
  it("names the page that hands off, as the vault page takes it, and nothing else", () => {
    assert.strictEqual(returnMember("/policy"), "&return=/policy")
    assert.strictEqual(returnMember("/approvals/apr_AbCdEfGhIjKlMnOp"), "&return=/approvals/apr_AbCdEfGhIjKlMnOp")
    assert.strictEqual(returnMember("/approvals/"), "&return=/approvals")
    assert.strictEqual(returnMember("/"), "&return=/")
    for (const path of ["//evil.example", "/a.b", "/a%2Fb", "/a b"]) assert.strictEqual(returnMember(path), "", path)
  })

  it("carries the enforced sign-in start's expiry in the vault handoff fragment, which the proxy verifies under the ceremony MAC", async () => {
    const started = await Effect.runPromise(
      Schema.decodeUnknownEffect(R21SignInStarted)({
        nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAA",
        vaultUrl: "https://vault.example.com",
        ceremony_id: "AAECAwQFBgcICQoLDA0ODw",
        gate_ceremony_mac: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        expires_at_s: "1797739200",
      }),
    )
    assert.strictEqual(started.expires_at_s, "1797739200")
    assert.strictEqual(
      signInFragment(started),
      "signin=AAAAAAAAAAAAAAAAAAAAAAAAAAA&ceremony=AAECAwQFBgcICQoLDA0ODw&mac=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&expires=1797739200",
    )
    assert.strictEqual(
      signInFragment({ nonce: started.nonce, vaultUrl: started.vaultUrl }),
      "signin=AAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
  })

  it("builds each machine link of link_fragments.json with a return path, which the vault page reads back", () => {
    const links: {
      machine: ReadonlyArray<{
        vault_origin: string
        agent_id: string
        instance_id: string | null
        return_path: string | null
        url: string
      }>
    } = JSON.parse(readFileSync(new URL("../../../../../proxy/docs/testdata/link_fragments.json", import.meta.url), "utf8"))
    const withReturn = links.machine.filter((link) => link.return_path !== null)
    assert.isAbove(withReturn.length, 0)
    for (const link of withReturn) {
      assert.strictEqual(
        vaultHref(link.vault_origin, machineFragment(link.agent_id, link.return_path ?? undefined, link.instance_id)),
        link.url,
      )
    }
    assert.strictEqual(
      machineFragment("ci-web", "/approvals/apr_1", "jwt:web-deploy:run:12345"),
      "machine=ci-web&instance=jwt:web-deploy:run:12345&return=/approvals/apr_1",
    )
    // Invalid instance ids are omitted rather than producing a link the vault page refuses.
    assert.strictEqual(machineFragment("ci-web", "/approvals/apr_1", "not-valid"), "machine=ci-web&return=/approvals/apr_1")
  })

  it("refuses vault page URLs whose scheme is neither https: nor http:", () => {
    assert.strictEqual(httpVaultUrl("javascript:alert(1)"), null)
    assert.strictEqual(httpVaultUrl("data:text/html,hi"), null)
    assert.strictEqual(httpVaultUrl("not a url"), null)
    assert.strictEqual(httpVaultUrl("https://vault.example.com/#audit-export=exp_123")?.href, "https://vault.example.com/#audit-export=exp_123")
    assert.strictEqual(credentialHref("not a url", "github-a1b2c3d4"), null)
    assert.strictEqual(credentialHref("javascript:alert(1)", "github-a1b2c3d4"), null)
    assert.throws(() => vaultHref("javascript:alert(1)", "passkeys"))
  })
})
