/**
 * The proxy CA, read from the proxy listener and pinned by the SHA-256 the
 * vault page puts in the setup line (C265). The listener speaks TLS with a
 * leaf from the proxy CA and sends the CA after it, so the CLI opens TLS to
 * it, sends nothing, and keeps the CA only when its SHA-256 is the line's
 * and the leaf is the CA's, for the host the line names. Only then does
 * anything send the capability token to that listener.
 */
import { X509Certificate } from "node:crypto"
import { isIP } from "node:net"
import { connect, type DetailedPeerCertificate } from "node:tls"
import { Effect, Schema } from "effect"
import { sha256Hex } from "../intake/source"

/** How long the TLS handshake with the proxy listener may take. */
const handshakeMillis = 10_000

/** The certificate the peer sent after its leaf, if it sent one. */
const issuerOf = (leaf: DetailedPeerCertificate): DetailedPeerCertificate | undefined => {
  const issuer = leaf.issuerCertificate
  return issuer === undefined || issuer.raw === undefined || issuer.raw.length === 0 ? undefined : issuer
}

/** Why a proxy CA was not kept: what the person or the agent reads. */
export class ProxyCARefused extends Schema.TaggedError<ProxyCARefused>()("ProxyCARefused", { reason: Schema.String }) {}

/**
 * The proxy CA in PEM, when the listener at `host`:`port` sends one whose
 * SHA-256 is `sha256` and whose key signed the leaf it presents for `host`.
 */
export const pinnedProxyCA = (input: {
  readonly host: string
  readonly port: number
  readonly sha256: string
  readonly source?: string
}) =>
  Effect.callback<string, ProxyCARefused>((resume) => {
    const where = `${input.host}:${input.port}`
    let settled = false
    const done = (outcome: Effect.Effect<string, ProxyCARefused>) => {
      if (settled) return
      settled = true
      socket.destroy()
      resume(outcome)
    }
    const refuse = (reason: string) => done(Effect.fail(new ProxyCARefused({ reason })))
    const socket = connect({
      host: input.host,
      port: input.port,
      ...(isIP(input.host) === 0 ? { servername: input.host } : {}),
      // Checked below against the pinned CA, before anything is sent.
      rejectUnauthorized: false,
      ALPNProtocols: ["http/1.1"],
    })
    socket.setTimeout(handshakeMillis, () => refuse(`the proxy listener at ${where} did not finish TLS within ${handshakeMillis / 1000} s`))
    socket.on("error", (error: Error) => refuse(`could not reach the proxy listener at ${where}: ${error.message}`))
    socket.on("secureConnect", () => {
      const leaf = socket.getPeerCertificate(true)
      const issuer = issuerOf(leaf)
      if (issuer === undefined) return refuse(`the proxy listener at ${where} sent no CA after its certificate`)
      const got = sha256Hex(issuer.raw)
      if (got !== input.sha256) {
        return refuse(`the proxy listener at ${where} sent a CA whose SHA-256 is ${got}, not the ${input.sha256} ${input.source ?? "in the setup line"}`)
      }
      const ca = new X509Certificate(issuer.raw)
      const cert = new X509Certificate(leaf.raw)
      const named = isIP(input.host) === 0 ? cert.checkHost(input.host) !== undefined : cert.checkIP(input.host) !== undefined
      if (!ca.ca || !cert.verify(ca.publicKey) || !named) {
        return refuse(`the proxy listener at ${where} sent a certificate that this CA did not issue for ${input.host}`)
      }
      done(Effect.succeed(ca.toString()))
    })
  })
