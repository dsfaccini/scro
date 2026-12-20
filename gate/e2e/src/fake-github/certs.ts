import { join } from "node:path"
import { toolPath } from "../paths"
import { run } from "../processes"

export interface UpstreamCertificates {
  /** The CA the test broker trusts for upstream TLS (`SCRO_PROXY_TEST_UPSTREAM_CA`). */
  readonly caPem: string
  readonly certPem: string
  readonly keyPem: string
}

/**
 * A throwaway CA and one leaf for every GitHub host, made with openssl the
 * way the proxy process's `agent_docs/local-e2e.md` shows.
 */
export const makeUpstreamCertificates = async (dir: string, hosts: ReadonlyArray<string>): Promise<UpstreamCertificates> => {
  const env = { PATH: toolPath("openssl"), HOME: dir }
  const caPem = join(dir, "upstream-ca.pem")
  const caKey = join(dir, "upstream-ca.key")
  const certPem = join(dir, "fake-github.pem")
  const keyPem = join(dir, "fake-github.key")
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1"]
  await run("openssl", ["req", "-x509", ...ec, "-subj", "/CN=fake-github-ca", "-keyout", caKey, "-out", caPem], { env })
  await run(
    "openssl",
    [
      "req",
      "-x509",
      ...ec,
      "-subj",
      `/CN=${hosts[0] ?? "api.github.com"}`,
      "-addext",
      "basicConstraints=critical,CA:FALSE",
      "-addext",
      `subjectAltName=${hosts.map((h) => `DNS:${h}`).join(",")}`,
      "-CA",
      caPem,
      "-CAkey",
      caKey,
      "-keyout",
      keyPem,
      "-out",
      certPem,
    ],
    { env },
  )
  return { caPem, certPem, keyPem }
}
