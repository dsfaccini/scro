/**
 * Every preset's name, sorted, pinned to `proxy/docs/testdata/preset_names.json` by a test on
 * each side, and `custom` for a service with no preset (C297): `scro add-key`'s preset picker.
 * A preset added to the proxy process is added here in the same commit.
 */
export const presetNames = [
  "anthropic",
  "aws",
  "cerebras",
  "claude-code",
  "cloudflare",
  "cohere",
  "deepinfra",
  "deepseek",
  "e2b",
  "elevenlabs",
  "fireworks",
  "fly",
  "gcp",
  "gemini",
  "github",
  "google-workspace",
  "groq",
  "hetzner-cloud",
  "huggingface",
  "logfire",
  "logfire-read",
  "mcp",
  "minimax",
  "mistral",
  "moonshotai",
  "openai",
  "openrouter",
  "orcarouter",
  "pinecone",
  "polar",
  "polar-sandbox",
  "pydantic-ai-gateway",
  "railway",
  "railway-project",
  "refuseless",
  "tailscale",
  "tavily",
  "tinify",
  "together",
  "typesafe",
  "vultr",
  "xai",
  "zai",
  "zai-coding-plan",
] as const

/** What `scro add-key` takes as its preset: a preset's name, or `custom`. */
export const addKeyPresets = [...presetNames, "custom"] as const
