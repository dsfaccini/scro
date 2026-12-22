# Opt-in shared direct LLM gate (`llm`)

Design for `dsfaccini/scro#86` (`C-llm-gate`): Slice 1 provides the proxy validation, core classifier/policy/grant module, gate server wiring, and Policy/Approval UI; Slice 2 adds the Vault opt-in toggle, one-way C366 upgrade, and CLI `--gate llm` parity.

## Opt-in model and Tier-1 hosts

Direct LLM presets (`OpenAI`, `Anthropic`, `Gemini`, `OpenRouter` in `proxy/internal/presets/llm.go`) keep `Gate: ""` and remain outside `presets.GatedHosts()`. Existing ungated credentials observe zero gate latency and keep WebSocket upgrades working.

A credential opts in explicitly by setting `gate: "llm"`:

- **Vault Add Credential (Tier-1 presets only):** compact default-OFF `"Gate with llm policy & approvals"` checkbox (`>= 44px` touch target) with a sibling `(i)` info disclosure explaining default-off zero latency, proxy URL deny rules, 600 s Realtime cap, and SIP refusal. Checking it discloses default `llm.invoke` / approval rules, **Redacted** default payload visibility, and (on OpenAI and Gemini only) an amber WebSocket disabled warning.
- **Vault Replace / Edit secret on an already-gated Tier-1 credential:** the checkbox initializes checked to reflect the stored gate. Unchecking it displays a conspicuous warning that storing/replacing removes the `llm` gate (removal via store/replace only, never silent). Rule edits (`credential.set_rules`) omit `gate` on already-gated credentials per C366.
- **Vault one-way C366 upgrade on existing ungated Tier-1 credentials:** Credential detail offers a compact `"Enable llm gate"` action with a sibling `(i)` info disclosure that signs one `credential.set_rules` action adding `gate: "llm"` (keeping sealed secret, id, placeholder, and tokens intact). `setRules` (`proxy/internal/admin/mutate.go`) accepts `"" -> "llm"` only when `checkLlmGate(slices.Concat(body.Allow, body.Ask), llm.Gate)` passes. Returning to ungated stays store/replace-only.
- **CLI parity:** `scro key add <preset> --gate llm` (for `openai`, `anthropic`, `gemini`, or `openrouter`) validates `--gate` client-side before any network call, checks the offer with `gate: "llm"`, sends `gate: "llm"` in `POST /v1/credential-offers`, and displays `Gate: llm` explicitly (plus WebSocket warning on OpenAI/Gemini) on the Vault offer-review screen before signing. `credential.add` rejects offers whose action `gate` disagrees with the offer's `gate`.

### Tier-1 opt-in vs non-Tier-1 direct LLM presets

| Preset group | Examples | Default gate | Vault toggle / CLI `--gate llm` | Controls in force |
| --- | --- | --- | --- | --- |
| Tier-1 opt-in | `openai`, `anthropic`, `gemini`, `openrouter` | `""` (ungated) | Available (default OFF in Vault; `--gate llm` in CLI; one-way C366 upgrade on existing keys) | Ungated: proxy allow/deny rules, 600 s Realtime cap, SIP refusal. Gated (`llm`): model policy, high-risk tool/write/job/token-mint approvals, `redacted` default visibility, WebSockets disabled (`refSocketGated`). |
| Non-Tier-1 direct LLM | `groq`, `mistral`, `deepseek`, `cohere`, `cerebras`, `fireworks`, `together`, `xai`, etc. | `""` (ungated) | Not shown (Vault forms untouched; CLI rejects `--gate llm` before any network call) | Proxy allow/deny rules and preset-specific caps/refusals only. |

`checkLlmGate` (`proxy/internal/admin/actions.go`, backed by `llm.CheckAllow` in `proxy/internal/llm/llm.go`) enforces two invariants on every `credential.put`, `credential.put_many`, `credential.set_rules`, and credential offer with `gate: "llm"`:

1. Every host in `allow` and `ask` must belong to the pinned Tier-1 host set on port 443:
   - `api.openai.com` (`openai`)
   - `api.anthropic.com` (`anthropic`)
   - `generativelanguage.googleapis.com` (`gemini`)
   - `openrouter.ai` (`openrouter`)
2. All rules on a single credential must target **one** Tier-1 provider. Mixing two Tier-1 providers or mixing a Tier-1 host with any non-Tier-1 host is rejected.

`proxy/internal/proxy/inject.go` forwards `llm.DeclaredNames` (non-credential Anthropic, OpenAI, Gemini upload, and OpenRouter attribution headers) for gated `llm` credentials.

## WebSockets

`proxy/internal/proxy/socket.go` rejects WebSocket upgrades with `refSocketGated` whenever a matching credential has `Gate != ""`. Ungated direct LLM credentials remain unaffected. Ephemeral Realtime token minting (`POST /v1/realtime/client_secrets`, `POST /v1/realtime/translations/client_secrets`) is classified as `llm.token_mint` (`ask`, `grantCap: "none"`, loophole warning) and remains bounded by `lifetimecap`.

## Closed route tables and action taxonomy

| Action | Default | Grant cap | Coverage |
| --- | --- | --- | --- |
| `llm.read` | `allow` | `none` | Explicit closed metadata-only list (`models` list/get, `batches` list/get, `files` list/get metadata, OpenRouter `key`, Anthropic `messages/batches` list/get, `count_tokens` / `:countTokens`) |
| `llm.invoke` | `allow` (known model only) | `480m / 50,000` (`anyModel`: `240m / 10,000`) | Synchronous inference: OpenAI `/v1/chat/completions`, `/v1/responses`, `/v1/completions`, `/v1/embeddings`, `/v1/moderations`, `/v1/audio/*`, `/v1/images/*`; Anthropic `/v1/messages`; Gemini `:generateContent`, `:streamGenerateContent`, `:embedContent`, `:batchEmbedContents`; OpenRouter `/api/v1/chat/completions`, `/api/v1/completions`, `/api/v1/embeddings`, `/api/v1/responses` |
| `llm.tool_invoke` | `ask` | `60m / 20` | Additive action emitted alongside `llm.invoke` on high-risk server-side/remote tools (`mcp_servers`, OpenAI `tools[].type` in `{mcp, computer_use_preview, code_interpreter}`, Gemini `codeExecution`/`computerUse` camelCase & snake_case) or unreadable/cut/invalid inference bodies |
| `llm.file_write` | `ask` | `60m / 20` | OpenAI/Anthropic file writes and deletes; OpenAI `vector_stores`/`containers` writes; Gemini `/upload/**` and writes on `files`/`cachedContents`/`fileSearchStores` |
| `llm.job_create` | `ask` | `60m / 20` | OpenAI `batches`, `fine_tuning/jobs`, `evals`; Anthropic `messages/batches`; Gemini `:batchGenerateContent`, `tunedModels` writes |
| `llm.token_mint` | `ask` | `none` | OpenAI Realtime `client_secrets` and `translations/client_secrets` (carries loophole warning) |
| `llm.other` | `ask` | `none` | Every unlisted route/method on a Tier-1 host, including unlisted GETs and content downloads (`GET /v1/files/{id}/content`, `GET /v1/messages/batches/{id}/results`, `GET /v1beta/files/{id}:download`) |

## Model grammar, strict JSON, and OpenRouter `models[]`

- **Zero static model catalogs.** `isValidLlmModel` accepts one anchored grammar (`<= 200` chars, trimmed-equal, no `*`, no control chars, no `..`, no empty segments).
- **Strict JSON.** Inference routes parse bodies with `parseStrictJson` (duplicate-key rejecting). Cut (`body_truncated`), streamed, empty, non-object, duplicate-key, missing/non-string `model`, or invalid model syntax fail closed to `model: undefined, unknown: ["model"]`, emit `body-not-read` or `body-not-json` / `invalid-model`, and emit additive `llm.tool_invoke`.
- **OpenRouter `models[]` fail-closed.** Whenever own property `"models"` is present in an OpenRouter inference body (alongside or instead of scalar `model`, even single-element or equal-valued), classify `model: undefined, unknown: ["model"]` with finding `openrouter-models-array`. Routing preferences under `provider` (`order`/`only`/`ignore`) may pass with a valid scalar `model`.
- **`llm.invoke` evaluation.** Definite known models inherit `allow` by default. Whenever `unknown` includes `"model"`, `matchLlmFacts` returns `noMatch` for model-pattern `allow` rules and `matchAtLeast("ask")` for absent/wildcard `allow` rules, forcing `ask` while allowing explicit `deny` rules to win.

## Prompt visibility and `count_tokens`

`LlmPolicy.payloadVisibility` is person-only (excluded from `LlmPolicyEdit`, preserved verbatim by `applyLlmEdits`), with absent default `"redacted"` (strictly count-only: zero prompt text, tool/function names, raw MIME strings, file URIs, or credentials). Reducing visibility (`full -> summary -> redacted`) marks `loosens: true` in `llmDiffLoosens`.

Prompt-bearing `llm.read` routes (`POST /v1/messages/count_tokens`, `POST /v1[beta|alpha]/models/{model}:countTokens`) run through `extractDirectLlmPayload` (`gate/packages/core/src/llm-payload.ts`) under `payloadVisibility` identically to inference routes so `llm.read` cannot become a prompt-persistence side channel.

## Composable `ScopeAxis` grants and `#76` metadata

- `llmModelAxis` (`--ent-a`) carries `#76` `observable` metadata: `{ dimension: "model", partitionKey: "credential", valuePattern: llmModelPatternSource }`.
- `llmProviderAxis` (`--ent-b`) pins `provider`.
- `llmOperationAxis` (`--ent-c`) switches between exact operation and `Any llm.invoke op` (locked dashed when model widens or in `From now on`).
- Structural `modelFamily` (`vendor/*`) is offered **only** on OpenRouter when `model` matches `^([a-z0-9][a-z0-9._-]*)/[^/]+$`. OpenAI, Anthropic, and Gemini offer `exact`, `anyOperation`, and `anyModel`.
- `Stop asking` drafts stay pinned to `provider` (and `model` / `vendor/*` / `anyModel`) and `(thisMachine | everyMachine)`, with no `"whole account"` or `"whole provider"` mislabel.
