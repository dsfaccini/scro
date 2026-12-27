import { assert, describe, it } from "@effect/vitest"
import { withArticle } from "./article"

describe("withArticle", () => {
  it("picks the article of every preset's title and the names the CLI prints (proxy/internal/presets)", () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ["OpenAI", "an OpenAI"],
      ["openai", "an openai"],
      ["Anthropic", "an Anthropic"],
      ["AWS", "an AWS"],
      ["aws", "an aws"],
      ["ElevenLabs", "an ElevenLabs"],
      ["OpenRouter", "an OpenRouter"],
      ["xAI", "an xAI"],
      ["xai", "an xai"],
      ["GitHub", "a GitHub"],
      ["Google Cloud", "a Google Cloud"],
      ["gcp", "a gcp"],
      ["Azure", "an Azure"],
      ["Hugging Face", "a Hugging Face"],
      ["Hetzner Cloud", "a Hetzner Cloud"],
      ["Slack", "a Slack"],
      ["Session Syncer broker", "a Session Syncer broker"],
      ["Polar", "a Polar"],
      ["MiniMax", "a MiniMax"],
      ["Fly.io", "a Fly.io"],
      ["Z.ai", "a Z.ai"],
      ["Railway project token", "a Railway project token"],
    ]
    for (const [word, expected] of cases) assert.strictEqual(withArticle(word), expected)
  })
})
