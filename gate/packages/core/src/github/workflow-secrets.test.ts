// spar-07 H9 (docs/reviews/spar-07-system.md): secrets a branch push or a pull request runs with, no approval asked.
import { assert, describe, it } from "@effect/vitest"
import { unguardedSecrets } from "./workflow-secrets"

const scan = (text: string, path = ".github/workflows/ci.yml") => unguardedSecrets([{ path, text }], [], "main")

describe("spar-07 H9: unguarded secrets", () => {
  it("flags a job a push or a pull request runs that reads secrets with no environment", () => {
    const text = `
on: [push, pull_request]
env:
  SHARED: \${{ secrets.Sentry_DSN }}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: npm test
        env:
          NPM_TOKEN: \${{ secrets.npm_token }}
          GH: \${{ secrets.GITHUB_TOKEN }}
  deploy:
    environment: production
    steps:
      - run: ./deploy
        env:
          KEY: \${{ secrets.DEPLOY_KEY }}
  release:
    uses: ./.github/workflows/release.yml
    secrets: inherit
`
    assert.deepStrictEqual(scan(text), [
      { _tag: "Unguarded", workflow: ".github/workflows/ci.yml", job: "test", events: ["push", "pull_request"], secrets: ["SENTRY_DSN", "NPM_TOKEN"] },
      { _tag: "Unguarded", workflow: ".github/workflows/ci.yml", job: "release", events: ["push", "pull_request"], secrets: ["inherit", "SENTRY_DSN"] },
    ])
  })

  it("reads secrets by a computed name as *", () => {
    const text = `
on: pull_request
jobs:
  a:
    steps:
      - run: echo "\${{ toJSON(secrets) }}"
  b:
    environment: { name: staging }
    steps:
      - run: echo "\${{ secrets[matrix.name] }}"
`
    assert.deepStrictEqual(scan(text), [
      { _tag: "Unguarded", workflow: ".github/workflows/ci.yml", job: "a", events: ["pull_request"], secrets: ["*"] },
    ])
  })

  it("skips a push only to the default branch or to tags, and triggers no agent push reaches", () => {
    const job = `jobs:\n  a:\n    steps:\n      - run: x \${{ secrets.TOKEN }}\n`
    assert.deepStrictEqual(scan(`on:\n  push:\n    branches: [main]\n${job}`), [])
    assert.deepStrictEqual(scan(`on:\n  push:\n    tags: ["v*"]\n${job}`), [])
    assert.deepStrictEqual(scan(`on: [workflow_dispatch, release]\n${job}`), [])
    // A glob, another branch or branches-ignore may match a branch the agent pushes.
    for (const filter of ["branches: [main, develop]", 'branches: ["release/*"]', "branches-ignore: [main]"]) {
      assert.deepStrictEqual(
        scan(`on:\n  push:\n    ${filter}\n${job}`).map((f) => f._tag),
        ["Unguarded"],
        filter,
      )
    }
  })

  it("surfaces a file it cannot read or fetch", () => {
    assert.deepStrictEqual(scan("on: [push\n"), [
      { _tag: "Unread", workflow: ".github/workflows/ci.yml", reason: "the file is not valid YAML" },
    ])
    assert.deepStrictEqual(unguardedSecrets([], [".github/workflows/big.yml"], "main"), [
      { _tag: "Unread", workflow: ".github/workflows/big.yml", reason: "scro could not fetch the file" },
    ])
  })
})
