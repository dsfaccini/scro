/**
 * Every `POST` of the Azure specifications that may hand out a credential
 * is decided: by a table of `operations.ts`, or on the reviewed list of
 * those that neither return a credential nor only read.
 */
import { assert, describe, it } from "@effect/vitest"
import { credentialCandidates, reviewedOthers } from "./credential-candidates.fixture"
import { credentialReads, credentialRotations, listReads } from "./credential-operations"
import { operationNames, postAction } from "./operations"

const decided = new Set([credentialReads, credentialRotations, listReads, reviewedOthers].flatMap(operationNames))
const undecided = (candidates: string) => operationNames(candidates).filter((operation) => !decided.has(operation))

describe("the credential-returning operations of the Azure specifications", () => {
  it("are each decided, and an operation no list names is found", () => {
    assert.deepStrictEqual(undecided(credentialCandidates), [])
    assert.deepStrictEqual(undecided("Microsoft.Example/things: fetchPassword listKeys"), ["microsoft.example/things/fetchpassword", "microsoft.example/things/listkeys"])
  })

  it("take the action their list says", () => {
    for (const operation of operationNames(credentialReads)) assert.include(["credential.read", "secret.read"], postAction(operation), operation)
    for (const operation of operationNames(credentialRotations)) assert.strictEqual(postAction(operation), "credential.rotate", operation)
    for (const operation of operationNames(listReads)) assert.strictEqual(postAction(operation), "read", operation)
    for (const operation of operationNames(reviewedOthers)) assert.notStrictEqual(postAction(operation), "read", operation)
  })

  it("are on one list only", () => {
    const all = [credentialReads, credentialRotations, listReads, reviewedOthers].flatMap(operationNames)
    assert.strictEqual(all.length, new Set(all).size)
  })

  it("an unlisted list* reads as credential.read, and any other unlisted POST is no read", () => {
    assert.strictEqual(postAction("microsoft.example/things/listanything"), "credential.read")
    assert.strictEqual(postAction("microsoft.example/things/getanything"), "write.other")
  })
})
