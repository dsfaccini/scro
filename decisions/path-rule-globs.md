- C-path-rule-globs [credential] In an allow, ask or deny rule's path, `*` beside other characters (`app-*`, `*.tgz`, `pre*post`) matches any text within its segment; `**` stays a whole final segment — a rule can cover a family of names without covering every resource on the host, and a rule that crosses segments stays easy to see.

Details:
- `*` matches zero or more characters. A segment that is only `*` still matches one whole segment.
- On the hosts that let an encoded `/` through inside a segment (`allowlist.Request.EncodedSlash`), a `*` beside other characters never matches one in an allow rule, and does in a deny or ask rule: each takes the stricter reading. A segment that is only `*` matches it in each.
- A deny or ask glob also matches what it matches followed by `.suffix` or `:suffix`, as a literal segment does (D31, D146).
- Matching takes the leftmost place of each literal part and never backtracks, so a rule with many `*` costs linear time (`globMatches` in `proxy/internal/allowlist/allowlist.go`, `TestSegmentGlobStress`).
- `allowlist.Validate` is the authority. The CLI (`validatePathForm` in `gate/apps/cli/src/keys/rules.ts`) and the vault page (`rulePathError` in `proxy/internal/admin/assets/dotenv.js`, called by `parseRuleLines`) check the same form locally before a key prompt or passkey tap. The vault page's `rulesAllow` gives the same answers, pinned by `proxy/internal/admin/testdata/rule_match.json`.
- The vault page warns of an auth-bearing path when a glob takes an auth-bearing word, such as `tok*`, joins one with `*`, such as `oauth*token` or `tokens*create`, or takes a common name of several words, such as `api-*` for `api-keys` (`isAuthBearingPath`). A segment that is only `*` does not count.
- An update a preset offers for its WebSocket routes keeps a deny rule with such a glob (`presetSocketUpdate`), since no preset rule replaces the rest of what it refuses.
- The gate's `FETCH_PATHS` globs go through the same validator and matcher, so they take the same form.
