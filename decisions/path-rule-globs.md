- C-path-rule-globs [credential] In an allow, ask or deny rule's path, `*` beside other characters (`app-*`, `*.tgz`, `pre*post`) matches any text within its segment; `**` stays a whole final segment — a rule can cover a family of names without covering every resource on the host, and a rule that crosses segments stays easy to see.

Details:
- `*` matches zero or more characters. A segment that is only `*` still matches one whole segment.
- An allow rule's glob never matches an encoded `/`, on the hosts that let one through inside a segment included (`allowlist.Request.EncodedSlash`); a deny or ask rule's glob does. Each reads the unclear case as the stricter answer.
- A deny or ask glob also matches what it matches followed by `.suffix` or `:suffix`, as a literal segment does (D31, D146).
- Matching takes the leftmost place of each literal part and never backtracks, so a rule with many `*` costs linear time (`globMatches` in `proxy/internal/allowlist/allowlist.go`, `TestSegmentGlobStress`).
- `allowlist.Validate` is the authority. The CLI checks the same form before it sends a rule (`validatePathForm` in `gate/apps/cli/src/keys/rules.ts`). The vault page's `rulesAllow` gives the same answers, pinned by `proxy/internal/admin/testdata/rule_match.json`.
- The vault page warns of an auth-bearing path when a glob takes an auth-bearing word, such as `tok*`. A segment that is only `*` does not count.
