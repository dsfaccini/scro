- C-empty-roles-deny [gate] A passkey with an explicit empty role list may decide and sign nothing; only a passkey with no role list falls back to what its kind allows. — An empty list that reaches the gate must fail closed, never grant everything.

- `hasAuthority` and `effectiveRoles` in `gate/packages/core/src/principal.ts` read an omitted or `null` list as the solo default and an empty one as no roles.
- The proxy process reads a stored empty list as its default role and sends no `roles` for it, so a solo passkey keeps its authority. The rule here covers what the gate receives.
