/**
 * Repeats the probes the strict argument reading rests on
 * (`src/slack/arguments.ts`), against slack.com with dummy tokens: how Slack
 * reads arguments, verbs, encodings and method names. It needs no account and
 * changes nothing.
 *
 *   bun run --filter @scro/core probe:slack
 *       Print each probe, and exit 1 when Slack answers one another way.
 */
declare const fetch: (
  url: string,
  init: { readonly method: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string },
) => Promise<{ text(): Promise<string> }>
declare const console: { log(message: string): void }
declare const process: { exitCode: number }

const form = "application/x-www-form-urlencoded"
const json = "application/json"
const dummy = "xoxb-scro-probe"

interface Sent {
  readonly verb?: string
  readonly host?: string
  readonly type?: string
  readonly body?: string
}

/** `target` is a method with its query. */
const ask = async (target: string, { verb = "POST", host = "slack.com", type, body }: Sent = {}): Promise<string> => {
  const response = await fetch(`https://${host}/api/${target}`, {
    method: verb,
    ...(type === undefined ? {} : { headers: { "content-type": type } }),
    ...(body === undefined ? {} : { body }),
  })
  return response.text()
}

/** Each probe: its name, the request, and the text the answer has, or lacks. */
const probes: ReadonlyArray<readonly [string, string, Sent, { readonly has?: string; readonly lacks?: string }]> = [
  ["the query and the form merge", "api.test?a=query", { type: form, body: "b=form" }, { has: '"args":{"a":"query","b":"form"}' }],
  ["the form value wins over the query", "api.test?a=query", { type: form, body: "a=form" }, { has: '"a":"form"' }],
  ["the last duplicate form key wins", "api.test", { type: form, body: "a=first&a=last" }, { has: '"a":"last"' }],
  ["api.test ignores a JSON body", "api.test", { type: json, body: '{"a":"json"}' }, { lacks: '"a":"json"' }],
  ["text/plain arguments are ignored", "api.test", { type: "text/plain", body: "a=plain" }, { lacks: '"a":"plain"' }],
  ["JSON's Content-Type is case-sensitive", "chat.postMessage", { type: "Application/JSON", body: "{}" }, { has: "invalid_post_type" }],
  ["a form's Content-Type is not", "api.test", { type: "Application/X-WWW-Form-Urlencoded", body: "a=cased" }, { has: '"a":"cased"' }],
  ["multipart/form-data is parsed", "api.test", { type: "multipart/form-data; boundary=x", body: '--x\r\nContent-Disposition: form-data; name="a"\r\n\r\npart\r\n--x--\r\n' }, { has: '"a":"part"' }],
  ["GET reaches a method that posts", "chat.postMessage", { verb: "GET" }, { has: "not_authed" }],
  ["PUT reaches a method that posts", "chat.postMessage", { verb: "PUT" }, { has: "not_authed" }],
  ["DELETE reaches a method that posts", "chat.postMessage", { verb: "DELETE" }, { has: "not_authed" }],
  ["a token in the form is read", "auth.test", { type: form, body: `token=${dummy}` }, { has: "invalid_auth" }],
  ["a token in the query is read", `auth.test?token=${dummy}`, {}, { has: "invalid_auth" }],
  ["method names are case-sensitive", "CHAT.postmessage", {}, { has: "unknown_method" }],
  ["www.slack.com serves the Web API", "auth.test", { host: "www.slack.com" }, { has: "not_authed" }],
  ["api.slack.com serves the Web API", "auth.test", { host: "api.slack.com" }, { has: "not_authed" }],
]

for (const [name, target, sent, expected] of probes) {
  const answer = (await ask(target, sent)).replaceAll("\\/", "/")
  const holds = (expected.has === undefined || answer.includes(expected.has)) && (expected.lacks === undefined || !answer.includes(expected.lacks))
  console.log(`${holds ? "same   " : "CHANGED"} ${name}${holds ? "" : `: ${answer.slice(0, 300)}`}`)
  if (!holds) process.exitCode = 1
}
