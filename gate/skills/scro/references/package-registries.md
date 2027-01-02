# Publish to npm, PyPI, TestPyPI or crates.io

- `HTTPS_PROXY` sends `npm`, `pnpm`, `bun`, `uv`, `twine` and `cargo` through
  the proxy. Never use a real registry token; tell the person where it is,
  never its value.
- Reading packages runs alone. A read that carries no token needs neither a
  key nor an unlocked vault. A release asks the person: publish, deprecate, unpublish,
  dist-tag, visibility, collaborator and trusted publisher changes on npm, each file upload on PyPI, and publish, yank and unyank on crates.io.
  Uploads to TestPyPI run alone.
- Run every command that asks with a timeout of at least 100 seconds. On
  `scro: … is waiting for approval`, follow "When the person must approve".
- When you ask for an npm key, tell the person to add each vault egress IP the
  vault page shows under Allowed IP Ranges, IPv4 as `/32` and IPv6 as `/128`.
- When the machine lacks a key, run `scro key request npm`, `pypi`,
  `testpypi` or `crates-io`.

## What the person sees

The approval names the method, the host and the path. It shows neither the
version nor the files, only that the request has a body scro did not read.
Before you publish, tell the person the package, the version and what is in it
(`npm pack --dry-run`, or the files in `dist/`).

## npm

- npm and pnpm read the token from `~/.npmrc`, not from the environment. Add
  this line once, as it is; the variable holds a placeholder:
  `//registry.npmjs.org/:_authToken=${NPM_TOKEN}`. `bun publish` reads
  `NPM_CONFIG_TOKEN` itself.
- With that line, npm sends the placeholder on every request, installs
  included. Installs then need the key and an unlocked vault. To install public
  packages without them, leave the line out of `.npmrc` until you publish.
- Prefer `npm stage publish` for a release. It runs alone and needs no
  one-time password. The version is public only once a maintainer approves it
  with their second factor. scro refuses that approval, so the person does it
  outside this machine.
- `npm publish` with a one-time password sends the request twice, and each one
  asks the person. A code from an authenticator app can expire while scro
  holds the request: ask the person to be ready before you take one. A token that skips the second factor needs one approval,
  but npm plans to stop such tokens from publishing directly around January
  2027.
- `npm login`, `npm logout`, `npm token`, `npm org`, `npm team`, `npm owner`,
  `npm access grant` and `revoke`, and changes to the npm profile are refused. The person does them on npmjs.com.

## PyPI and TestPyPI

- `uv publish` reads `UV_PUBLISH_TOKEN`, and `twine upload` reads
  `TWINE_PASSWORD` with `TWINE_USERNAME=__token__`. The env file sets them.
  Pass `--verbose` to `twine upload`: without it, twine leaves out the reason
  of a refusal.
- Each file is one request, so a wheel and an sdist are two approvals on PyPI.
- For TestPyPI, run `uv publish --publish-url https://test.pypi.org/legacy/`
  or `twine upload -r testpypi`. When this machine holds a key for each of the
  two, ask for the second one with names of its own, such as
  `scro key request testpypi --env TEST_PYPI_TOKEN`, and run
  `UV_PUBLISH_TOKEN="$TEST_PYPI_TOKEN" uv publish …`.
- Installs from `https://test.pypi.org/simple/` need no key.

## crates.io

- `cargo publish`, `cargo yank` and `cargo yank --undo` read
  `CARGO_REGISTRY_TOKEN`. Do not run `cargo login`.
- `cargo owner --add` and `--remove`, API tokens and trusted publishing are
  refused. The person does them on crates.io.

## Trusted publishing goes around scro

With a trusted publisher, a CI workflow trades its own OIDC identity for a
short-lived registry token and publishes with it. scro sees none of that.

- `npm trust` asks the person. Before you run it, tell them that whoever can
  change that workflow can then publish the package with no approval in scro.
- On PyPI and crates.io, only the person can set up a trusted publisher, on the
  registry's site.
- A push to the branch or tag that starts such a workflow is then the release.
  Say so when you ask for that push.
