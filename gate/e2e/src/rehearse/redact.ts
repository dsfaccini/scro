/**
 * Redacts synthetic credentials, setup codes, machine tokens, cookies, and
 * raw auth headers from all rehearsal logs, verdicts, and diagnostic files.
 * Never persists raw secrets even under `--keep`.
 */

const secretPatterns: ReadonlyArray<readonly [RegExp, string]> = [
  [/\b(Authorization|Cookie|Set-Cookie)\s*:\s*[^\r\n]+/gi, "$1: [redacted]"],
  [/\bscro_[A-Za-z0-9_-]{12,}/g, "[redacted:machine-token]"],
  [/\bghp_e2e[0-9a-f]{12,}/g, "[redacted:github-token]"],
  [/\bfm2_[A-Za-z0-9_-]{12,}(?:,fm2_[A-Za-z0-9_-]{12,})?/g, "[redacted:fly-token]"],
  [/https:\/\/[^:@/\s]+:[^@/\s]+@([^\s]+)/g, "https://[redacted:proxy-auth]@$1"],
  [/"setup_code"\s*:\s*"[A-Z2-7]{16,}"/g, '"setup_code":"[redacted:setup-code]"'],
  [/setup_code=[A-Z2-7]{16,}/g, "setup_code=[redacted:setup-code]"],
]

export class SecretRedactor {
  readonly #secrets = new Set<string>()

  add(secret: string): void {
    if (secret.length >= 6) this.#secrets.add(secret)
  }

  scrub(text: string): string {
    let out = text
    // Replace longest secrets first so composite strings (e.g. full setup lines) redact whole.
    const sorted = [...this.#secrets].toSorted((a, b) => b.length - a.length)
    for (const secret of sorted) {
      if (out.includes(secret)) out = out.replaceAll(secret, "[redacted]")
    }
    for (const [pattern, replacement] of secretPatterns) {
      out = out.replace(pattern, replacement)
    }
    return out
  }

  /** Returns true when `text` still contains any registered raw secret. */
  containsRawSecret(text: string): boolean {
    for (const secret of this.#secrets) {
      if (text.includes(secret)) return true
    }
    return false
  }
}
