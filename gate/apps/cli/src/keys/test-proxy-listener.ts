/**
 * Test helper: a proxy listener as far as its TLS goes. It presents a leaf
 * from a fresh proxy CA, then the CA, as `proxy/internal/ca` does, and
 * answers nothing. `openssl` makes the CA and the leaves, so no key is
 * kept in the repo.
 */
import { spawnSync } from "node:child_process"
import { X509Certificate } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createServer } from "node:tls"
import { Effect } from "effect"
import { sha256Hex } from "../intake/source"

const openssl = (dir: string, args: ReadonlyArray<string>) => {
  const r = spawnSync("openssl", args, { cwd: dir, encoding: "utf8" })
  if (r.status !== 0) throw new Error(`openssl ${args.join(" ")}: ${r.stderr}`)
}

/** A proxy CA, and a leaf from it for each subject alternative name. */
export const testProxyCA = (sans: ReadonlyArray<string>) => {
  const dir = mkdtempSync(join(tmpdir(), "scro-proxy-ca-"))
  try {
    const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl(dir, ["req", "-x509", ...ec, "-days", "2", "-subj", "/O=scro/CN=scro CA", "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.crt"])
    const leaves = sans.map((san, i) => {
      openssl(dir, ["req", ...ec, "-subj", "/CN=proxy", "-keyout", `${i}.key`, "-out", `${i}.csr`])
      writeFileSync(join(dir, `${i}.cnf`), `subjectAltName=${san}\n`)
      openssl(dir, ["x509", "-req", "-in", `${i}.csr`, "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "1", "-extfile", `${i}.cnf`, "-out", `${i}.crt`])
      return { key: readFileSync(join(dir, `${i}.key`), "utf8"), cert: readFileSync(join(dir, `${i}.crt`), "utf8") }
    })
    const pem = readFileSync(join(dir, "ca.crt"), "utf8")
    return { pem, sha256: sha256Hex(new X509Certificate(pem).raw), leaves }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** A TLS listener on 127.0.0.1 that presents `leaf`, then `caPem`; its port. Closed with the scope. */
export const serveProxyTLS = (leaf: { readonly key: string; readonly cert: string }, caPem: string) =>
  Effect.acquireRelease(
    Effect.callback<{ readonly port: number; readonly close: () => void }>((resume) => {
      const server = createServer({ key: leaf.key, cert: `${leaf.cert}${caPem}` }, (socket) => socket.end())
      server.listen(0, "127.0.0.1", () => {
        const address = server.address()
        resume(Effect.succeed({ port: typeof address === "object" && address !== null ? address.port : 0, close: () => server.close() }))
      })
    }),
    (listener) => Effect.sync(listener.close),
  )
