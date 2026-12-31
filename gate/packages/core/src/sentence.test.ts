import { assert, describe, it } from "@effect/vitest"
import { awsReachWords } from "./aws/reach-words"
import { azureReachWords } from "./azure/reach-words"
import { cloudflareReachPhrase, cloudflareReachWords } from "./cloudflare/reach-words"
import { flyReachWords } from "./fly/reach-words"
import { gcpReachWords } from "./gcp/reach-words"
import { workspaceReachWords } from "./googleworkspace/reach-words"
import { llmReachWords } from "./llm/reach-words"
import { railwayReachWords } from "./railway/reach-words"
import { anyOperation, anySentence, modelSentence, operationSentence, reachChipOf, sentenceText, sentenceVerbs, titleWords } from "./sentence"

describe("sentence helpers", () => {
  it("strips trailing commas from both operation and joins in anyOperation across all reach phrases", () => {
    const all = {
      aws: awsReachWords,
      azure: azureReachWords,
      cloudflare: cloudflareReachWords,
      fly: flyReachWords,
      gcp: gcpReachWords,
      googleworkspace: workspaceReachWords,
      llm: llmReachWords,
      railway: railwayReachWords,
    }
    for (const [gate, phrases] of Object.entries(all)) {
      for (const [action, phrase] of Object.entries(phrases)) {
        const { operation, joins } = anyOperation(action, phrase)
        assert.isFalse(operation.endsWith(","), `${gate} ${action} operation ends with comma: ${operation}`)
        assert.isFalse(joins.endsWith(","), `${gate} ${action} joins ends with comma: ${joins}`)
        const text = sentenceText(anySentence(action, phrase, "the target t1"))
        assert.notMatch(text, /, the target t1$/, `${gate} ${action}: ${text}`)
        assert.notMatch(text, /, (?:at|from|in|for|of|on|over|to|with) the target t1$/, `${gate} ${action}: ${text}`)
      }
    }

    const storeSecret = anyOperation("secret.write", cloudflareReachPhrase("secret.write", "store/s"))
    assert.deepStrictEqual(storeSecret, { operation: "put or delete any secret of, or delete", joins: "" })

    assert.deepStrictEqual(anyOperation("queue.write", cloudflareReachWords["queue.write"]), {
      operation: "change or delete, change any consumer of, or send, acknowledge or purge any message",
      joins: " of",
    })
    assert.deepStrictEqual(anyOperation("spend.commit", cloudflareReachWords["spend.commit"]), {
      operation: "buy, transfer or change the registration of, order any certificate for, change the plan of, or turn Argo or Cache Reserve on or off",
      joins: " for",
    })
    assert.deepStrictEqual(anyOperation("d1.query", cloudflareReachWords["d1.query"]), {
      operation: "run any SQL (reads and writes)",
      joins: " on",
    })
    assert.deepStrictEqual(anyOperation("data.read", cloudflareReachWords["data.read"]), {
      operation: "read or pull any stored data, message or log, or ask any AI search",
      joins: " of",
    })
    assert.deepStrictEqual(anyOperation("secret.read", flyReachWords["secret.read"]), {
      operation: "read, or decrypt anything",
      joins: " with",
    })
    assert.deepStrictEqual(anyOperation("postgres.write", flyReachWords["postgres.write"]), {
      operation: "fork, or make any change to anything (users and backups included)",
      joins: " in",
    })
    assert.deepStrictEqual(anyOperation("service.settings_write", railwayReachWords["service.settings_write"]), {
      operation: "change any setting of, or disconnect the code source",
      joins: " of",
    })
    assert.deepStrictEqual(anyOperation("cloud_agent.write", railwayReachWords["cloud_agent.write"]), {
      operation: "change, checkpoint, archive, sleep, wake or delete, or cancel any task",
      joins: " of",
    })
    assert.deepStrictEqual(anyOperation("deployment.control", railwayReachWords["deployment.control"]), {
      operation: "restart, stop, sleep, cancel or remove any deployment, or run any cron",
      joins: " of",
    })
  })

  it("omits dangling prepositions and trailing commas when target is empty", () => {
    assert.strictEqual(sentenceText(anySentence("queue.write", cloudflareReachWords["queue.write"], "")), "change or delete, change any consumer of, or send, acknowledge or purge any message")
    assert.strictEqual(sentenceText(operationSentence({ action: "d1.query", operation: "query D1 database", target: "" })), "query D1 database")
    assert.strictEqual(sentenceText(operationSentence({ action: "d1.query", operation: "query D1 database", target: "the D1 database app", any: cloudflareReachWords["d1.query"] }, { any: true, target: "" })), "run any SQL (reads and writes)")
    assert.strictEqual(sentenceText(modelSentence({ operation: "send any request,", joins: " to,", model: "gpt-4" })), "send any request to gpt-4")
  })

  it("recognizes route, AWS, GCP, and Azure operation verbs without prefixing run", () => {
    const cases: ReadonlyArray<readonly [title: string, expected: string]> = [
      ["Charge Polar order of 12.50 USD for alice@example.com", "charge Polar order of 12.50 USD for alice@example.com"],
      ["Expire Tailscale device web-01's key", "expire Tailscale device web-01's key"],
      ["Authorize security group ingress", "authorize security group ingress"],
      ["Apply pending maintenance action", "apply pending maintenance action"],
      ["Batch get secret value", "batch get secret value"],
      ["Converse", "converse"],
      ["Count tokens", "count tokens"],
      ["Describe instances", "describe instances"],
      ["Reboot instances", "reboot instances"],
      ["Untag resource", "untag resource"],
      ["Provision product", "provision product"],
      ["Deprovision service", "deprovision service"],
      ["Purchase reserved instances", "purchase reserved instances"],
      ["Monitor instances", "monitor instances"],
      ["Unmonitor instances", "unmonitor instances"],
      ["Replicate secret", "replicate secret"],
      ["Report instance status", "report instance status"],
      ["Select object content", "select object content"],
      ["Decode authorization message", "decode authorization message"],
      ["Label resource", "label resource"],
      ["Unlabel resource", "unlabel resource"],
      ["Advertise byoip cidr", "advertise byoip cidr"],
      ["Bundle instance", "bundle instance"],
      ["Stream generate content", "stream generate content"],
      ["Embed content", "embed content"],
      ["Predict endpoint", "predict endpoint"],
      ["Bulk insert rows", "bulk insert rows"],
      ["Decrypt with key app-key", "decrypt with key app-key"],
      ["Wrap key app-key", "wrap key app-key"],
      ["Unwrap key app-key", "unwrap key app-key"],
      ["Backup secret db-pass", "backup secret db-pass"],
      ["Deallocate virtual machine web-1", "deallocate virtual machine web-1"],
    ]
    for (const [title, expected] of cases) {
      const [first = ""] = expected.split(" ", 1)
      assert.isTrue(sentenceVerbs.has(first), first)
      assert.strictEqual(titleWords(title), expected)
    }
    assert.strictEqual(titleWords("Machines update"), "run Machines update")
  })

  it("resolves phrase[1] with empty joins when reachChipOf has no override for a place target", () => {
    const cases: ReadonlyArray<readonly [action: string, phrase: typeof awsReachWords[keyof typeof awsReachWords], expectedChip: string]> = [
      ["object.read", awsReachWords["object.read"], "read any object"],
      ["parameter.read", awsReachWords["parameter.read"], "read any parameter"],
      ["secret.read", azureReachWords["secret.read"], "read any secret"],
      ["subscription.cancel", azureReachWords["subscription.cancel"], "cancel any subscription"],
      ["service.create", railwayReachWords["service.create"], "create any service"],
    ]
    for (const [action, phrase, expectedChip] of cases) {
      assert.isTrue(Array.isArray(phrase), `${action} phrase should be a [named, anywhere] tuple`)
      assert.deepStrictEqual(reachChipOf(action, phrase, undefined, "anything in org acme"), {
        chip: expectedChip,
        joins: "",
      })
    }
  })
})
