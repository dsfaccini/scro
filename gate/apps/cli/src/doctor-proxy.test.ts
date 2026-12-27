/**
 * `scro doctor` on the proxy password and the proxy CA outside scro: a copy
 * git keeps of the machine token, the credential helpers git would run for
 * it, and a proxy CA a keychain or a Linux trust store holds. Each is a note.
 */
import { spawnSync } from "node:child_process"
import { X509Certificate } from "node:crypto"
import { symlinkSync, unlinkSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { fixture } from "./intake/fixtures"
import { envFileText } from "./keys/env-file"
import { caLines } from "./keys/setup-proxy"
import { testCAs } from "./keys/test-ca"
import { runCli } from "./run-cli"

const token = "scro_tok0000000001_secretsecretsecretsecret"
const proxyUrl = `https://laptop:${token}@vault.example.com:8080`
const proxyLine = `export HTTPS_PROXY=${proxyUrl}`
const [scroCA, cramCA] = testCAs

const doctor = (f: ReturnType<typeof fixture>, env: Readonly<Record<string, string>> = {}) =>
  runCli({ url: "http://127.0.0.1:9", machine: f.layer(env) }, "doctor")

const clean = () => {
  const f = fixture()
  f.gh(undefined)
  return f
}

const helperNote =
  "  ~/.gitconfig line 2: credential.helper: a credential helper git runs for the machine token in ~/.config/scro/env. Run scro run --agent laptop -- scro setup env. The env file clears earlier Git credential helpers that match this proxy URL."

const helperRuns = "a credential helper git runs for the machine token"

describe("scro doctor on the proxy password and the proxy CA", () => {
  it.effect("notes a copy of the machine token in git's credential store, never its value", () =>
    Effect.gen(function* () {
      const f = clean()
      f.write("home/.git-credentials", `https://github.com\n${proxyUrl}\n`)
      const r = yield* doctor(f)
      assert.strictEqual(r.code, 0)
      assert.include(r.out, "  ~/.git-credentials line 2: vault.example.com:8080: a copy of the machine token. Delete the line. If the helper synced it elsewhere, replace and revoke this machine token on the vault page.")
      assert.notInclude(r.out.join("\n"), token)
    }),
  )

  it.effect("keeps a distinct Fedora legacy bundle visible without using it to attribute anchors", () =>
    Effect.gen(function* () {
      const f = clean()
      const pem = scroCA?.pem ?? ""
      const extracted = "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
      f.write("home/.config/scro/ca.pem", pem)
      f.write("etc/pki/ca-trust/source/anchors/scro.pem", pem)
      f.write("etc/pki/tls/certs/ca-bundle.crt", pem)
      f.write(extracted, cramCA?.pem ?? "")

      const legacyNote = "etc/pki/tls/certs/ca-bundle.crt: scro CA: a stored copy of the proxy CA. Check whether any app uses this copy."
      const onlyLegacyMatches = (yield* doctor(f)).out.join("\n")
      assert.include(onlyLegacyMatches, "etc/pki/ca-trust/source/anchors/scro.pem: scro CA: a stored copy of the proxy CA.")
      assert.include(onlyLegacyMatches, legacyNote)
      assert.notInclude(onlyLegacyMatches, "sudo update-ca-trust")

      f.write(extracted, pem)
      const bothMatch = (yield* doctor(f)).out.join("\n")
      assert.include(bothMatch, "etc/pki/ca-trust/source/anchors/scro.pem: scro CA: the proxy CA. Delete the file, then run sudo update-ca-trust.")
      assert.include(bothMatch, legacyNote)
    }),
  )

  it.effect("notes a credential helper git runs for an env file's machine token, until the env file or a later config resets the helpers for the proxy's URL", () =>
    Effect.gen(function* () {
      const f = clean()
      const oldEnv = `${[proxyLine, ...caLines].join("\n")}\n`
      f.write("home/.gitconfig", "[credential]\n\thelper = osxkeychain\n")
      f.write("home/.config/scro/env", oldEnv)
      const before = yield* doctor(f)
      assert.strictEqual(before.code, 0)
      assert.include(before.out, helperNote)
      assert.notInclude(before.out.join("\n"), token)

      f.write("home/.config/scro/env", envFileText(proxyLine, caLines))
      assert.notInclude((yield* doctor(f)).out, helperNote)

      f.write("home/.config/scro/env", oldEnv)
      // git matches a URL without a scheme by host and port, and one with a user by that user.
      const helps = (config: string) =>
        Effect.gen(function* () {
          f.write("home/.gitconfig", `[credential]\n\thelper = osxkeychain\n${config}`)
          return (yield* doctor(f)).out.join("\n").includes(helperRuns)
        })
      assert.isFalse(yield* helps('[credential "https://vault.example.com:8080"]\n\thelper =\n'))
      assert.isFalse(yield* helps('[credential "vault.example.com:8080"]\n\thelper =\n'))
      assert.isTrue(yield* helps('[credential "vault.example.com"]\n\thelper =\n'))
      assert.isFalse(yield* helps('[credential "https://laptop@vault.example.com:8080"]\n\thelper =\n'))
      assert.isTrue(yield* helps('[credential "https://other@vault.example.com:8080"]\n\thelper =\n'))

      f.write("home/.gitconfig", '[credential "https://*.example.com:8080"]\n\thelper = store\n[credential "https://github.com"]\n\thelper =\n')
      assert.include((yield* doctor(f)).out.join("\n"), `~/.gitconfig line 2: credential.helper: ${helperRuns}`)
    }),
  )

  it.effect("matches Git's scheme-less sections against the port written in the proxy URL", () =>
    Effect.gen(function* () {
      const f = clean()
      const host = "vault.example.com"
      for (const { port, section, runs } of [
        { port: ":443", section: host, runs: true },
        { port: "", section: `${host}:443`, runs: true },
        { port: ":443", section: `${host}:443`, runs: false },
        { port: ":443", section: `https://${host}`, runs: false },
      ]) {
        f.write("home/.gitconfig", `[credential]\n\thelper = "!echo INERT_HELPER >&2"\n[credential "${section}"]\n\thelper =\n`)
        const git = spawnSync("git", ["credential", "approve"], {
          cwd: f.project,
          env: { PATH: process.env.PATH, HOME: f.home, GIT_CONFIG_NOSYSTEM: "1" },
          input: `protocol=https\nhost=${host}${port}\nusername=laptop\npassword=inert\n\n`,
          encoding: "utf8",
        })
        assert.strictEqual(git.status, 0, git.stderr || git.error?.message)
        assert.strictEqual(git.stderr.includes("INERT_HELPER"), runs, section)
        const r = yield* doctor(f, { HTTPS_PROXY: `https://laptop:${token}@${host}${port}` })
        assert.strictEqual(r.out.join("\n").includes(helperRuns), runs, section)
      }
    }),
  )

  it.effect("gives generic helper remediation when the proxy account is not a machine name", () =>
    Effect.gen(function* () {
      const f = clean()
      const account = "laptop;invalid"
      f.write("home/.gitconfig", "[credential]\n\thelper = store\n")
      f.write("home/.config/scro/env", `${[proxyLine.replace("laptop", account), ...caLines].join("\n")}\n`)

      const r = yield* doctor(f)
      const out = r.out.join("\n")
      assert.strictEqual(r.code, 0)
      assert.include(out, helperRuns)
      assert.include(out, "Reconnect this machine with scro setup env --connect.")
      assert.include(out, "The env file clears earlier Git credential helpers that match this proxy URL.")
      assert.notInclude(out, "scro run --agent")
      assert.notInclude(out, account)
      assert.notInclude(out, token)
    }),
  )

  it.effect("reads Fedora's generated TLS bundle when the compatibility link is absent", () =>
    Effect.gen(function* () {
      const f = clean()
      const pem = scroCA?.pem ?? ""
      f.write("home/.config/scro/ca.pem", pem)
      f.write("etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", pem)

      const bundleNote = "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem: scro CA: the proxy CA. Remove it from the trust store"
      assert.include((yield* doctor(f)).out.join("\n"), bundleNote)

      f.write("etc/pki/ca-trust/source/anchors/scro.pem", pem)
      const withAnchor = (yield* doctor(f)).out.join("\n")
      assert.include(withAnchor, "etc/pki/ca-trust/source/anchors/scro.pem: scro CA: the proxy CA. Delete the file, then run sudo update-ca-trust.")
      assert.notInclude(withAnchor, bundleNote)
    }),
  )

  it.effect("notes the machine token and each proxy CA a keychain holds, found by attributes only", () =>
    Effect.gen(function* () {
      const f = clean()
      const login = `${f.home}/Library/Keychains/login.keychain-db`
      const system = `${f.root}/Library/Keychains/System.keychain`
      const scroPem = scroCA?.pem ?? ""
      const cramPem = cramCA?.pem ?? ""
      const scroHash = new X509Certificate(scroPem).fingerprint256.replace(/:/g, "")
      const cramHash = new X509Certificate(cramPem).fingerprint256.replace(/:/g, "")
      const unrelatedHash = "2".repeat(64)
      const certificate = (cn: string, hash: string) => `SHA-256 hash: ${hash}\nattributes:\n    "labl"<blob>="${cn}"\n`
      const item = (acct: string) => `keychain: "${login}"\nclass: "inet"\nattributes:\n    "acct"<blob>="${acct}"\n`
      f.write(
        "usr/bin/security",
        [
          "#!/bin/sh",
          'for a in "$@"; do case "$a" in -g|-w) echo LEAKED; exit 0 ;; esac; done',
          "cmd=$1; shift",
          'case "$cmd" in',
          "find-internet-password)",
          "  acct=; server=; port=; proto=",
          '  while [ $# -gt 1 ]; do case "$1" in -a) acct=$2 ;; -s) server=$2 ;; -P) port=$2 ;; -r) proto=$2 ;; esac; shift 2; done',
          '  case "$server $port $proto" in',
          `    "vault.example.com 8080 htps") case "$acct" in laptop) printf '%s' '${item("laptop")}' ;; laptop+active) printf '%s' '${item("laptop+active")}' ;; "") printf '%s' '${item("laptop+review")}' ;; *) exit 44 ;; esac ;;`,
          `    "corp.example.com 3128 htps") printf '%s' '${item("corp")}' ;;`,
          "    *) exit 44 ;;",
          "  esac; exit 0 ;;",
          'find-certificate) case "$3|$4|$5" in',
          `  "scro CA|-Z|${login}") printf '%s' '${certificate("scro CA", scroHash)}' ;;`,
          `  "cram CA|-Z|${system}") printf '%s' '${certificate("cram CA", cramHash)}' ;;`,
          `  "scro CA|-Z|${system}") printf '%s' '${certificate("my scro CA", "1".repeat(64))}${certificate("scro CA", unrelatedHash)}' ;;`,
          "  esac; exit 0 ;;",
          "esac",
          "exit 1",
          "",
        ].join("\n"),
        0o755,
      )
      f.write("home/.config/scro/ca.pem", scroPem)
      f.write("home/.config/scro/env.corp", "export HTTPS_PROXY=https://corp:hunter2@corp.example.com:3128\n")
      const r = yield* doctor(f, { HTTPS_PROXY: proxyUrl.replace("laptop:", "laptop+active:") })
      assert.strictEqual(r.code, 0)
      const out = r.out.join("\n")
      assert.notInclude(out, "LEAKED")
      assert.notInclude(out, token)
      assert.notInclude(out, "corp.example.com")
      assert.include(
        r.out,
        "  ~/Library/Keychains/login.keychain-db: laptop@vault.example.com:8080: a keychain item that may hold a copy of the machine token. Verify the item belongs to scro in Keychain Access before deleting it with security delete-internet-password -a laptop -s vault.example.com -P 8080 -r htps. If the helper synced it elsewhere, replace and revoke this machine token on the vault page.",
      )
      assert.include(out, "laptop+active@vault.example.com:8080: a keychain item that may hold a copy of the machine token.")
      assert.include(out, "laptop+review@vault.example.com:8080: a keychain item that may hold a copy of the machine token.")
      assert.include(
        r.out,
        `  ~/Library/Keychains/login.keychain-db: scro CA: the proxy CA. Remove it in Keychain Access (SHA-256: ${scroHash}). Load scro's env file to supply the proxy CA to clients that read its CA settings. For an app whose API base URL you can set, run scro setup gateway.`,
      )
      for (const [name, hash] of [["cram CA", cramHash], ["scro CA", unrelatedHash]]) {
        assert.include(r.out, `  ${system}: ${name}: a certificate that may be a proxy CA. Compare its fingerprint (SHA-256: ${hash}) with your proxy CA.`)
      }
      assert.notInclude(out, "1".repeat(64))
    }),
  )

  it.effect("looks up the full active Keychain account at the maximum machine and label lengths", () =>
    Effect.gen(function* () {
      const f = clean()
      const machine = "m".repeat(64)
      const account = `${machine}+${"s".repeat(64)}`
      f.write("usr/bin/security", [
        "#!/bin/sh",
        'for a in "$@"; do case "$a" in -g|-w) exit 44 ;; esac; done',
        `[ "$1" = find-internet-password ] && [ "$2" = -a ] && [ "$3" = '${account}' ] || exit 44`,
        `printf '%s\\n' 'keychain: "${f.home}/Library/Keychains/login.keychain-db"'`,
        "",
      ].join("\n"), 0o755)

      const r = yield* doctor(f, { HTTPS_PROXY: proxyUrl.replace("laptop:", `${account}:`) })
      assert.strictEqual(r.code, 0)
      assert.include(r.out.join("\n"), `${account}@vault.example.com:8080: a keychain item that may hold a copy of the machine token.`)
      assert.notInclude(r.out.join("\n"), token)
    }),
  )

  it.effect("notes a proxy CA in a Linux trust store: the file that adds it, else the bundle that holds it", () =>
    Effect.gen(function* () {
      const anchored = clean()
      anchored.write("home/.config/scro/ca.pem", scroCA?.pem ?? "")
      anchored.write("usr/local/share/ca-certificates/scro/scro.crt", scroCA?.pem ?? "")
      anchored.write("etc/ssl/certs/ca-certificates.crt", scroCA?.pem ?? "")
      const a = yield* doctor(anchored)
      assert.strictEqual(a.code, 0)
      const fromAnchor = a.out.join("\n")
      assert.include(fromAnchor, "usr/local/share/ca-certificates/scro/scro.crt: scro CA: the proxy CA. Delete the file, then run sudo update-ca-certificates.")
      assert.notInclude(fromAnchor, "ca-certificates.crt: scro CA")

      const unknown = clean()
      unknown.write("usr/local/share/ca-certificates/scro/scro.crt", scroCA?.pem ?? "")
      unknown.write("etc/pki/tls/certs/ca-bundle.crt", cramCA?.pem ?? "")
      const b = yield* doctor(unknown)
      const scroHash = new X509Certificate(scroCA?.pem ?? "").fingerprint256.replace(/:/g, "")
      const cramHash = new X509Certificate(cramCA?.pem ?? "").fingerprint256.replace(/:/g, "")
      assert.strictEqual(b.code, 0)
      assert.include(b.out, `  ${unknown.root}/usr/local/share/ca-certificates/scro/scro.crt: scro CA: a certificate that may be a proxy CA. Compare its fingerprint (SHA-256: ${scroHash}) with your proxy CA.`)
      assert.include(b.out, `  ${unknown.root}/etc/pki/tls/certs/ca-bundle.crt: cram CA: a certificate that may be a proxy CA. Compare its fingerprint (SHA-256: ${cramHash}) with your proxy CA.`)
      assert.notInclude(b.out.join("\n"), "etc/pki/tls/certs/ca-bundle.crt: scro CA")
      assert.notInclude(b.out.join("\n"), "Remove it")

      unknown.write("home/.config/scro/ca.pem", cramCA?.pem ?? "")
      assert.include((yield* doctor(unknown)).out.join("\n"), "/etc/pki/tls/certs/ca-bundle.crt: cram CA: the proxy CA. Remove it from the trust store this file is built from, then rebuild the file.")
    }),
  )

  it.effect("uses only the matching Linux store bundle for anchor cleanup and keeps independent bundle notes", () =>
    Effect.gen(function* () {
      const f = clean()
      const pem = scroCA?.pem ?? ""
      f.write("home/.config/scro/ca.pem", pem)
      f.write("usr/local/share/ca-certificates/scro.crt", pem)
      const fedoraBundle = f.write("etc/pki/tls/certs/ca-bundle.crt", pem)

      const fedoraNote = "etc/pki/tls/certs/ca-bundle.crt: scro CA: the proxy CA. Remove it from the trust store"
      const onlyFedora = (yield* doctor(f)).out.join("\n")
      assert.include(onlyFedora, "usr/local/share/ca-certificates/scro.crt: scro CA: a stored copy of the proxy CA.")
      assert.notInclude(onlyFedora, "sudo update-ca-certificates")
      assert.include(onlyFedora, fedoraNote)

      const debianBundle = f.write("etc/ssl/certs/ca-certificates.crt", pem)
      unlinkSync(debianBundle)
      symlinkSync(fedoraBundle, debianBundle)
      const linked = (yield* doctor(f)).out.join("\n")
      assert.include(linked, "usr/local/share/ca-certificates/scro.crt: scro CA: a stored copy of the proxy CA.")
      assert.notInclude(linked, "sudo update-ca-certificates")
      assert.include(linked, fedoraNote)

      unlinkSync(debianBundle)
      f.write("etc/ssl/certs/ca-certificates.crt", pem)
      const both = (yield* doctor(f)).out.join("\n")
      assert.include(both, "usr/local/share/ca-certificates/scro.crt: scro CA: the proxy CA. Delete the file, then run sudo update-ca-certificates.")
      assert.include(both, fedoraNote)

      const extracted = f.write("etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", pem)
      f.write("etc/pki/ca-trust/source/anchors/scro.pem", pem)
      unlinkSync(fedoraBundle)
      symlinkSync(extracted, fedoraBundle)
      const native = (yield* doctor(f)).out.join("\n")
      assert.include(native, "etc/pki/ca-trust/source/anchors/scro.pem: scro CA: the proxy CA. Delete the file, then run sudo update-ca-trust.")
      assert.notInclude(native, fedoraNote)
    }),
  )

  it.effect("keeps Debian files outside the CA bundle or without the .crt suffix distinct", () =>
    Effect.gen(function* () {
      const f = clean()
      f.write("home/.config/scro/ca.pem", scroCA?.pem ?? "")
      f.write("usr/local/share/ca-certificates/scro.crt", scroCA?.pem ?? "")
      let out = (yield* doctor(f)).out.join("\n")
      assert.include(out, "usr/local/share/ca-certificates/scro.crt: scro CA: a stored copy of the proxy CA.")
      assert.notInclude(out, "sudo update-ca-certificates")

      const pem = clean()
      pem.write("home/.config/scro/ca.pem", scroCA?.pem ?? "")
      pem.write("usr/local/share/ca-certificates/scro.pem", scroCA?.pem ?? "")
      pem.write("etc/ssl/certs/ca-certificates.crt", scroCA?.pem ?? "")
      out = (yield* doctor(pem)).out.join("\n")
      assert.include(out, "usr/local/share/ca-certificates/scro.pem: scro CA: a stored copy of the proxy CA.")
      assert.include(out, "etc/ssl/certs/ca-certificates.crt: scro CA: the proxy CA. Remove it from the trust store")
    }),
  )
})
