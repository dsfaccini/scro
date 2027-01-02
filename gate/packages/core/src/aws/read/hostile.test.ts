/**
 * The readers' hostile corpus (`gate/docs/design/aws-gate.md` §3, "Parser
 * spec" and "Tests"; spar-11 §1 items 2 to 4 and 12): requests the gate and
 * AWS could read differently. Each is `Unclassified` with the code of the
 * rule that catches it. Most start from a botocore capture and change one
 * thing.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { utf8 } from "../../digest"
import { awsModels } from "../models.gen"
import { type ReadableCall, readAwsCall } from "./index"
import { bodyText, call, captured, outcome, readOk, withBody } from "./test-call"

const form = { "content-type": "application/x-www-form-urlencoded; charset=utf-8" }
const sm = { "content-type": "application/x-amz-json-1.1", "x-amz-target": "secretsmanager.GetSecretValue" }
const iam = (body: string, headers: Readonly<Record<string, string>> = form) =>
  call("iam", "POST", "https://iam.amazonaws.com/", { headers, body })
const ec2 = (body: string, headers: Readonly<Record<string, string>> = form) =>
  call("ec2", "POST", "https://ec2.us-east-1.amazonaws.com/", { headers, body })
const secrets = (body: string, headers: Readonly<Record<string, string>> = sm) =>
  call("secretsmanager", "POST", "https://secretsmanager.us-east-1.amazonaws.com/", { headers, body })
const headers = (c: ReadableCall, extra: Readonly<Record<string, string>>): ReadableCall => ({
  ...c,
  headers: { ...c.headers, ...extra },
})
const url = (c: ReadableCall, u: string): ReadableCall => ({ ...c, url: u })
const truncated = (c: ReadableCall): ReadableCall => ({ ...c, body_truncated: true })
const s3 = (method: string, path: string, options: Parameters<typeof call>[3] = {}) =>
  call("s3", method, `https://my-bucket.s3.amazonaws.com${path}`, options)
const runtime = "https://bedrock-runtime.us-east-1.amazonaws.com"
const arn = "arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Fabc123"
const converse = (path: string) =>
  url(captured("bedrock-runtime Converse"), `${runtime}${path}`)

// A body that is both a JSON object and a form that names IAM's CreateAccessKey.
const both = '{"x":"=1&Action=CreateAccessKey&Version=2010-05-08&UserName=bob&y="}'

const corpus: ReadonlyArray<readonly [name: string, call: ReadableCall, code: string]> = [
  // No model, a bad URL.
  ["signing null", { ...captured("iam GetRole"), signing: null }, "no-service-model"],
  ["a service model the gate does not vendor", { ...captured("iam GetRole"), signing: { service: "dynamodb", region: "us-east-1", service_model: "dynamodb" } }, "no-service-model"],
  ["plain http", url(captured("iam GetRole"), "http://iam.amazonaws.com/"), "bad-url"],
  ["a fragment", url(captured("s3 GetObject"), "https://my-bucket.s3.amazonaws.com/k#x"), "bad-url"],
  ["userinfo", url(captured("s3 GetObject"), "https://a@my-bucket.s3.amazonaws.com/k"), "bad-url"],

  // spar-11 §1 item 2, query: repeated and case-variant names, members off the shape, content type, x-amz-target.
  ["a repeated Action", iam("Action=ListRoles&Action=CreateAccessKey&Version=2010-05-08"), "repeated-name"],
  ["a repeated member", iam("Action=GetRole&Version=2010-05-08&RoleName=a&RoleName=b"), "repeated-name"],
  ["action= in lower case", iam("action=CreateAccessKey&Action=ListRoles&Version=2010-05-08"), "case-variant"],
  ["roleName= in another case", iam("Action=GetRole&Version=2010-05-08&roleName=ci"), "case-variant"],
  ["a member the shape lacks", iam("Action=GetRole&Version=2010-05-08&RoleName=ci&UserName=bob"), "unknown-member"],
  ["a nested member the shape lacks", iam("Action=CreateUser&Version=2010-05-08&UserName=b&Tags.member.1.Key=k&Tags.member.1.Owner=o"), "unknown-member"],
  ["a list index gap", iam("Action=CreateUser&Version=2010-05-08&UserName=b&Tags.member.2.Key=k&Tags.member.2.Value=v"), "bad-value"],
  ["a list index with a leading zero", iam("Action=CreateUser&Version=2010-05-08&UserName=b&Tags.member.01.Key=k&Tags.member.01.Value=v"), "bad-value"],
  ["a list given as Member", iam("Action=CreateUser&Version=2010-05-08&UserName=b&Tags.Member.1.Key=k&Tags.Member.1.Value=v"), "unknown-member"],
  ["a list both empty and filled", iam("Action=CreateUser&Version=2010-05-08&UserName=b&Tags=&Tags.member.1.Key=k&Tags.member.1.Value=v"), "bad-value"],
  ["an integer member that is not one", iam("Action=ListRoles&Version=2010-05-08&MaxItems=1e3"), "bad-value"],
  ["a JSON content type on a query host", iam(bodyText(captured("iam GetRole")), { "content-type": "application/json" }), "content-type"],
  ["no content type on a query host", iam(bodyText(captured("iam GetRole")), {}), "content-type"],
  ["x-amz-target on a query host", headers(captured("iam GetRole"), { "x-amz-target": "secretsmanager.GetSecretValue" }), "x-amz-target"],
  ["a JSON body that is also a form, as JSON to IAM", iam(both, { "content-type": "application/x-amz-json-1.1" }), "content-type"],
  ["a JSON body that is also a form, as a form to Secrets Manager", secrets(both, { ...sm, "content-type": "application/x-www-form-urlencoded" }), "content-type"],
  ["the same body as a form to IAM", iam(both), "unknown-member"],
  ["Version= other than the model's", iam("Action=GetRole&Version=2010-05-09&RoleName=ci"), "version-mismatch"],
  ["no Version=", iam("Action=GetRole&RoleName=ci"), "missing-member"],
  ["an Action the model does not name", iam("Action=MintEverything&Version=2010-05-08"), "unknown-operation"],
  ["a required member missing", iam("Action=GetRole&Version=2010-05-08"), "missing-member"],
  ["a % not followed by two hex digits", iam("Action=GetRole&Version=2010-05-08&RoleName=%zz"), "bad-encoding"],
  ["invalid UTF-8 after decoding", iam("Action=GetRole&Version=2010-05-08&RoleName=%FF"), "bad-encoding"],
  ["a raw non-ASCII byte", iam("Action=GetRole&Version=2010-05-08&RoleName=é"), "bad-encoding"],
  ["a pair with no =", iam("Action=GetRole&Version=2010-05-08&RoleName"), "bad-encoding"],
  ["a query string on a query host", url(captured("iam GetRole"), "https://iam.amazonaws.com/?Action=CreateAccessKey"), "query-string"],
  ["a GET on a query host", { ...captured("iam GetRole"), method: "GET" }, "bad-url"],
  ["a truncated form body", truncated(captured("iam GetRole")), "body-truncated"],

  // spar-11 §1 item 2, json.
  ["a repeated JSON key", secrets('{"SecretId": "dev/x", "SecretId": "prod/db"}'), "repeated-name"],
  ["a JSON key repeated in another case", secrets('{"SecretId": "dev/x", "secretId": "prod/db"}'), "repeated-name"],
  ["secretId in another case", secrets('{"secretId": "prod/db"}'), "case-variant"],
  ["a JSON member the shape lacks", secrets('{"SecretId": "prod/db", "Owner": "x"}'), "unknown-member"],
  ["a nested JSON member in another case", withBody(captured("secretsmanager BatchGetSecretValue by filter"), '{"Filters": [{"key": "name", "Values": ["prod/"]}]}'), "case-variant"],
  ["a form content type on a json host", secrets('{"SecretId": "prod/db"}', { ...sm, "content-type": "application/x-www-form-urlencoded" }), "content-type"],
  ["JSON 1.0 on a JSON 1.1 host", secrets('{"SecretId": "prod/db"}', { ...sm, "content-type": "application/x-amz-json-1.0" }), "content-type"],
  ["application/json on a json host", secrets('{"SecretId": "prod/db"}', { ...sm, "content-type": "application/json" }), "content-type"],
  ["no x-amz-target on a json host", secrets('{"SecretId": "prod/db"}', { "content-type": "application/x-amz-json-1.1" }), "x-amz-target"],
  ["another service's x-amz-target", secrets('{"SecretId": "prod/db"}', { ...sm, "x-amz-target": "AmazonSSM.GetParameter" }), "x-amz-target"],
  ["x-amz-target in another case", secrets('{"SecretId": "prod/db"}', { ...sm, "x-amz-target": "SecretsManager.GetSecretValue" }), "x-amz-target"],
  ["an x-amz-target operation the model does not name", secrets("{}", { ...sm, "x-amz-target": "secretsmanager.ExportAll" }), "unknown-operation"],
  ["null for a member", secrets('{"SecretId": null}'), "bad-value"],
  ["a number for a string member", secrets('{"SecretId": 7}'), "bad-value"],
  ["trailing bytes after the JSON", secrets('{"SecretId": "prod/db"} x'), "bad-encoding"],
  ["an empty json body", secrets(""), "bad-encoding"],
  ["a JSON array body", secrets("[]"), "bad-value"],
  ["a truncated json body", truncated(captured("secretsmanager PutSecretValue")), "body-truncated"],
  ["a query string on a json host", url(captured("ssm GetParameter"), "https://ssm.us-east-1.amazonaws.com/?Name=x"), "query-string"],

  // spar-11 §1 item 3: content-encoding, never decoded.
  ["gzip on a query host", headers(captured("iam GetRole"), { "content-encoding": "gzip" }), "content-encoding"],
  ["gzip on a json host", headers(captured("secretsmanager GetSecretValue"), { "content-encoding": "gzip" }), "content-encoding"],
  ["gzip on a rest-json host", headers(captured("bedrock-runtime Converse"), { "content-encoding": "gzip" }), "content-encoding"],
  ["identity on a json host", headers(captured("secretsmanager GetSecretValue"), { "content-encoding": "identity" }), "content-encoding"],
  ["gzip on an S3 configuration body", headers(captured("s3 DeleteObjects"), { "content-encoding": "gzip" }), "content-encoding"],
  ["gzip on an S3 bucket policy", headers(captured("s3 PutBucketPolicy"), { "content-encoding": "gzip" }), "content-encoding"],
  ["content-encoding on an S3 read without object metadata", headers(captured("s3 GetObject"), { "content-encoding": "gzip" }), "content-encoding"],

  // rest-json.
  ["x-amz-target on a rest-json host", headers(captured("bedrock-runtime Converse"), { "x-amz-target": "secretsmanager.GetSecretValue" }), "x-amz-target"],
  ["a form content type on a rest-json body", headers(captured("bedrock-runtime Converse"), { "content-type": "application/x-www-form-urlencoded" }), "content-type"],
  ["a label member in the body", withBody(captured("bedrock-runtime Converse"), '{"modelId": "other", "messages": []}'), "unknown-member"],
  ["a body member in another case", withBody(captured("bedrock-runtime Converse"), '{"Messages": []}'), "case-variant"],
  ["a union with two members", withBody(captured("bedrock-runtime Converse"), '{"messages": [{"role": "user", "content": [{"text": "a", "image": {"format": "png", "source": {"bytes": "AA=="}}}]}]}'), "bad-value"],
  ["a query key the operation lacks", url(captured("bedrock ListFoundationModels"), "https://bedrock.us-east-1.amazonaws.com/foundation-models?byProvider=Anthropic&owner=x"), "unknown-member"],
  ["a query key in another case", url(captured("bedrock ListFoundationModels"), "https://bedrock.us-east-1.amazonaws.com/foundation-models?ByProvider=Anthropic"), "case-variant"],
  ["a repeated query key", url(captured("bedrock ListFoundationModels"), "https://bedrock.us-east-1.amazonaws.com/foundation-models?byProvider=a&byProvider=b"), "repeated-name"],
  ["a raw + in a query value", url(captured("bedrock ListFoundationModels"), "https://bedrock.us-east-1.amazonaws.com/foundation-models?byProvider=a+b"), "bad-encoding"],
  ["a query member with no =", url(captured("bedrock ListFoundationModels"), "https://bedrock.us-east-1.amazonaws.com/foundation-models?byProvider"), "bad-value"],
  ["query authentication", url(captured("bedrock GetFoundationModel"), "https://bedrock.us-east-1.amazonaws.com/foundation-models/m?X-Amz-Signature=abc"), "query-authentication"],
  ["query authentication encoded and in another case", url(captured("s3 GetObject"), "https://my-bucket.s3.amazonaws.com/k?x-amz-%43redential=abc"), "query-authentication"],
  ["a SigV2 presigned URL", url(captured("s3 GetObject"), "https://my-bucket.s3.amazonaws.com/k?AWSAccessKeyId=AKIAEXAMPLE&Signature=abc&Expires=1"), "query-authentication"],
  ["a path no route matches", converse("/model/m/conversation"), "no-route"],
  ["a body on a GET", withBody(captured("bedrock GetFoundationModel"), '{"modelIdentifier": "x"}'), "unexpected-body"],
  ["a truncated job body, whose roleArn may sit past the cut", truncated(captured("bedrock CreateModelCustomizationJob")), "body-truncated"],
  [
    "a bidirectional stream",
    call("bedrock-runtime", "POST", `${runtime}/model/m/invoke-with-bidirectional-stream`, { body: "x" }),
    "event-stream",
  ],

  // spar-11 §1 item 4 and the matcher: reserved buckets, case variants, empty members, stray keys.
  ...["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"].flatMap((suffix): ReadonlyArray<readonly [string, ReadableCall, string]> => [
    [`a bucket ending ${suffix}, virtual-hosted`, call("s3", "GET", `https://ap${suffix}.s3.amazonaws.com/k`), suffix === ".mrap" ? "bad-url" : "reserved-bucket"],
    [`a bucket ending ${suffix}, path style`, call("s3", "GET", `https://s3.amazonaws.com/ap${suffix}/k`), "reserved-bucket"],
    [`a bucket ending ${suffix.toUpperCase()}, path style`, call("s3", "GET", `https://s3.us-west-2.amazonaws.com/AP${suffix.toUpperCase()}/k`), "reserved-bucket"],
  ]),
  ["GET /b/k?uploadId= reads as neither GetObject nor ListParts", s3("GET", "/k?uploadId="), "no-s3-operation"],
  ["GET /b/k?uploadId bare", s3("GET", "/k?uploadId"), "no-s3-operation"],
  ["GET /b/k?ACL, a case-variant subresource", s3("GET", "/k?ACL"), "no-s3-operation"],
  ["GET /b/k?acl=x, a subresource with a value", s3("GET", "/k?acl=x"), "no-s3-operation"],
  ["GET /b?list-type=3", s3("GET", "/?list-type=3"), "no-s3-operation"],
  ["a stray query key", s3("GET", "/k?owner=me"), "no-s3-operation"],
  ["a querystring member in another case", s3("GET", "/k?VersionId=v1"), "no-s3-operation"],
  ["an empty x-amz-copy-source", s3("PUT", "/k", { headers: { "x-amz-copy-source": "" } }), "no-s3-operation"],
  ["a repeated S3 query key", s3("GET", "/k?versionId=a&versionId=b"), "repeated-name"],
  ["x-amz-target on S3", headers(captured("s3 GetObject"), { "x-amz-target": "secretsmanager.GetSecretValue" }), "x-amz-target"],
  ["%2F in an S3 key", s3("GET", "/a%2Fb"), "bad-encoding"],
  ["a host that is not S3's", call("s3", "GET", "https://my-bucket.s3-website.amazonaws.com/k"), "bad-url"],
  ["a bucket name S3 does not issue", call("s3", "GET", "https://s3.amazonaws.com/My_Bucket/k"), "bad-value"],
  ["a body on an S3 read", s3("GET", "/k", { body: "x" }), "unexpected-body"],
  ["a JSON content type on an S3 configuration body", headers(captured("s3 PutBucketTagging"), { "content-type": "application/json" }), "content-type"],
  ["a truncated DeleteObjects body", truncated(captured("s3 DeleteObjects")), "body-truncated"],
  ["a truncated configuration body", truncated(captured("s3 PutBucketLifecycleConfiguration")), "body-truncated"],
  ["DeleteObjects without its body", withBody(captured("s3 DeleteObjects"), ""), "missing-member"],
  ["a repeated XML element that is not a list member", withBody(captured("s3 DeleteObjects"), '<Delete><Object><Key>a</Key></Object><Quiet>true</Quiet><Quiet>false</Quiet></Delete>'), "repeated-name"],
  ["a repeated key in one object", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>a</Key><Key>b</Key></Object></Delete>"), "repeated-name"],
  ["an XML element in another case", withBody(captured("s3 DeleteObjects"), "<Delete><Object><key>a</key></Object></Delete>"), "case-variant"],
  ["an XML element the shape lacks", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>a</Key><Owner>x</Owner></Object></Delete>"), "unknown-member"],
  ["the wrong root element", withBody(captured("s3 DeleteObjects"), "<Remove><Object><Key>a</Key></Object></Remove>"), "unknown-member"],
  ["a label member as an XML element", withBody(captured("s3 SelectObjectContent"), "<SelectObjectContentRequest><Bucket>other</Bucket><Expression>x</Expression><ExpressionType>SQL</ExpressionType><InputSerialization/><OutputSerialization/></SelectObjectContentRequest>"), "unknown-member"],
  [
    "a notification body in the deprecated schema, with its InvocationRole",
    withBody(captured("s3 PutBucketNotificationConfiguration"), "<NotificationConfiguration><CloudFunctionConfiguration><CloudFunction>arn:aws:lambda:us-east-1:123456789012:function:f</CloudFunction><InvocationRole>arn:aws:iam::123456789012:role/r</InvocationRole><Event>s3:ObjectCreated:*</Event></CloudFunctionConfiguration></NotificationConfiguration>"),
    "unknown-member",
  ],
  ["another xmlns", withBody(captured("s3 DeleteObjects"), '<Delete xmlns="http://example.com/"><Object><Key>a</Key></Object></Delete>'), "bad-xml"],
  ["an attribute the shape lacks", withBody(captured("s3 DeleteObjects"), '<Delete><Object id="1"><Key>a</Key></Object></Delete>'), "unknown-member"],
  ["a namespace prefix on an element", withBody(captured("s3 DeleteObjects"), '<s3:Delete xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/"><s3:Object><s3:Key>a</s3:Key></s3:Object></s3:Delete>'), "bad-xml"],
  ["an xsi prefix where no attribute member uses it", withBody(captured("s3 DeleteObjects"), '<Delete xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><Object><Key>a</Key></Object></Delete>'), "bad-xml"],
  ["a DTD with an external entity", withBody(captured("s3 DeleteObjects"), '<!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]><Delete><Object><Key>&x;</Key></Object></Delete>'), "bad-xml"],
  ["an undefined entity", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>&x;</Key></Object></Delete>"), "bad-xml"],
  ["a character reference", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>&#x61;</Key></Object></Delete>"), "bad-xml"],
  ["a comment", withBody(captured("s3 DeleteObjects"), "<Delete><!-- x --><Object><Key>a</Key></Object></Delete>"), "bad-xml"],
  ["a CDATA section", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key><![CDATA[a]]></Key></Object></Delete>"), "bad-xml"],
  ["a processing instruction", withBody(captured("s3 DeleteObjects"), "<Delete><?x y?><Object><Key>a</Key></Object></Delete>"), "bad-xml"],
  ["a carriage return in a key", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>a\rb</Key></Object></Delete>"), "bad-xml"],
  ["text beside elements", withBody(captured("s3 DeleteObjects"), "<Delete>x<Object><Key>a</Key></Object></Delete>"), "bad-xml"],
  ["content after the root", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>a</Key></Object></Delete><Delete/>"), "bad-xml"],
  ["a mismatched closing tag", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>a</Object></Key></Delete>"), "bad-xml"],
  ["a declaration in UTF-16", withBody(captured("s3 DeleteObjects"), '<?xml version="1.0" encoding="UTF-16"?><Delete><Object><Key>a</Key></Object></Delete>'), "bad-xml"],
  ["a boolean that is not one", withBody(captured("s3 DeleteObjects"), "<Delete><Object><Key>a</Key></Object><Quiet>1</Quiet></Delete>"), "bad-value"],
  ["a bucket policy that is not UTF-8", { ...captured("s3 PutBucketPolicy"), body_b64: "_w" }, "bad-encoding"],

  // spar-12 §1.7: botocore percent-encodes ;, which a server might split on.
  ["a raw ; in a form body", iam("Action=GetRole&Version=2010-05-08&RoleName=ci;x"), "bad-encoding"],
  ["a raw ; in a query", s3("GET", "/?list-type=2&prefix=a;b"), "bad-encoding"],

  // spar-12 §4: a declared header that is no member of the matched operation reaches AWS signed and unread.
  ["x-amz-acl on UploadPart", headers(captured("s3 UploadPart"), { "x-amz-acl": "public-read" }), "unknown-member"],
  ["x-amz-rename-source on PutObject", headers(captured("s3 PutObject"), { "x-amz-rename-source": "my-bucket/a" }), "unknown-member"],
  ["x-amz-tagging on CompleteMultipartUpload", headers(captured("s3 CompleteMultipartUpload"), { "x-amz-tagging": "a=b" }), "unknown-member"],
  ["object metadata on DeleteObject", headers(captured("s3 DeleteObject"), { "x-amz-meta-a": "b" }), "unknown-member"],
  ["a checksum header on an operation with no ChecksumAlgorithm", headers(captured("s3 GetObject"), { "x-amz-checksum-crc32": "AAAAAA==" }), "unknown-member"],
  ["a guardrail header on Converse, which takes it in the body", headers(captured("bedrock-runtime Converse"), { "x-amzn-bedrock-guardrailidentifier": "g1" }), "unknown-member"],

  // Cross-protocol smuggling guards.
  ["smithy-protocol on query", headers(captured("iam GetRole"), { "smithy-protocol": "rpc-v2-cbor" }), "unsupported-protocol"],
  ["smithy-protocol on ec2", ec2("Action=DescribeInstances&Version=2016-11-15", { ...form, "smithy-protocol": "rpc-v2-cbor" }), "unsupported-protocol"],
  ["smithy-protocol on json", headers(captured("secretsmanager GetSecretValue"), { "smithy-protocol": "rpc-v2-cbor" }), "unsupported-protocol"],
  ["smithy-protocol on rest-json", headers(captured("bedrock-runtime Converse"), { "smithy-protocol": "rpc-v2-cbor" }), "unsupported-protocol"],
  ["smithy-protocol on s3", headers(captured("s3 GetObject"), { "smithy-protocol": "rpc-v2-cbor" }), "unsupported-protocol"],
  ["smithy-protocol-extra on query", headers(captured("iam GetRole"), { "smithy-protocol-extra": "1" }), "unsupported-protocol"],
  ["undeclared x-amz-trailer on s3", headers(captured("s3 PutObject"), { "x-amz-trailer": "x-amz-checksum-crc32" }), "unknown-member"],
  ["undeclared x-amz-mfa on s3", headers(captured("s3 DeleteObject"), { "x-amz-mfa": "serial 123456" }), "unknown-member"],
  ["bare x-amz-meta- prefix on s3", headers(captured("s3 PutObject"), { "x-amz-meta-": "1" }), "unknown-member"],
  ["x-amzn-target on json", headers(captured("secretsmanager GetSecretValue"), { "x-amzn-target": "secretsmanager.GetSecretValue" }), "unsupported-protocol"],
  ["x-amzn-query-mode on query", headers(captured("iam GetRole"), { "x-amzn-query-mode": "true" }), "unsupported-protocol"],
  ["x-amzn-trace-id reaching gate", headers(captured("iam GetRole"), { "x-amzn-trace-id": "Root=1-abc" }), "unsupported-protocol"],
  ["unknown x-amzn-* header", headers(captured("bedrock-runtime Converse"), { "x-amzn-unknown": "1" }), "unsupported-protocol"],
  ["accept application/cbor on query", headers(captured("iam GetRole"), { accept: "application/cbor" }), "unsupported-protocol"],
  ["accept +cbor on json", headers(captured("secretsmanager GetSecretValue"), { accept: "application/json, application/vnd.foo+cbor;q=0.8" }), "unsupported-protocol"],
  ["accept application/cbor on s3", headers(captured("s3 GetObject"), { accept: "APPLICATION/CBOR" }), "unsupported-protocol"],
  ["accept escaped backslash then cbor media range", headers(captured("s3 GetObject"), { accept: 'application/json; profile="a\\\\", application/cbor' }), "unsupported-protocol"],
  ["accept quoted comma then +cbor media range", headers(captured("s3 GetObject"), { accept: 'application/json; profile="a,b", application/vnd.amazon+cbor' }), "unsupported-protocol"],
  ["accept unclosed quote fails closed", headers(captured("s3 GetObject"), { accept: 'application/json; profile="unclosed' }), "unsupported-protocol"],
  ["accept trailing backslash in quote fails closed", headers(captured("s3 GetObject"), { accept: 'application/json; profile="trailing\\' }), "unsupported-protocol"],
  ["accept quoted media type fails closed", headers(captured("s3 GetObject"), { accept: '"application/cbor"' }), "unsupported-protocol"],
  ["accept malformed unquoted quote smuggling refused", headers(captured("s3 GetObject"), { accept: 'application/json; p=x", application/cbor, text/plain; p=y"' }), "unsupported-protocol"],
  ["accept malformed bare quote param smuggling refused", headers(captured("s3 GetObject"), { accept: 'application/json; ", application/cbor, "' }), "unsupported-protocol"],
  ["accept malformed adjacent quotes smuggling refused", headers(captured("s3 GetObject"), { accept: 'application/json; p="a""b, application/cbor, q="y' }), "unsupported-protocol"],
  ["accept malformed escaped quote outside quotes smuggling refused", headers(captured("s3 GetObject"), { accept: 'application/json; p=\\"a, application/cbor, q="' }), "unsupported-protocol"],
  ["content-type malformed unquoted quote smuggling on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": 'application/json; p=x", application/cbor, text/plain; p=y"' }), "unsupported-protocol"],
  ["content-type malformed bare quote param smuggling on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": 'application/json; ", application/cbor, "' }), "unsupported-protocol"],
  ["content-type malformed adjacent quotes smuggling on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": 'application/json; p="a""b, application/cbor, q="y' }), "unsupported-protocol"],
  ["content-type malformed escaped quote outside quotes smuggling on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": 'application/json; p=\\"a, application/cbor, q="' }), "unsupported-protocol"],
  ["accept empty media type before semicolon fails closed", headers(captured("s3 GetObject"), { accept: "; q=0.8" }), "unsupported-protocol"],
  ["accept semicolon inside quoted param then cbor refused", headers(captured("s3 GetObject"), { accept: 'application/json; profile="a;b", application/cbor' }), "unsupported-protocol"],
  ["content-type unclosed quote off s3 fails closed", headers(captured("bedrock-runtime Converse"), { "content-type": 'application/json; profile="unclosed' }), "unsupported-protocol"],
  ["content-type quoted comma with cbor on bedrock is content-type not unsupported-protocol", headers(captured("bedrock-runtime Converse"), { "content-type": 'application/json; profile="a,application/cbor"' }), "content-type"],
  ["content-type quoted comma with cbor on iam is content-type not unsupported-protocol", headers(captured("iam GetRole"), { "content-type": 'application/json; profile="a,application/cbor"' }), "content-type"],
  ["accept spaces around slash refused", headers(captured("iam GetRole"), { accept: "application / cbor" }), "unsupported-protocol"],
  ["accept space after slash refused", headers(captured("iam GetRole"), { accept: "application/ cbor" }), "unsupported-protocol"],
  ["accept space before slash refused", headers(captured("iam GetRole"), { accept: "application /cbor" }), "unsupported-protocol"],
  ["accept trailing comment refused", headers(captured("iam GetRole"), { accept: "application/cbor (x)" }), "unsupported-protocol"],
  ["accept leading comment refused", headers(captured("iam GetRole"), { accept: "(x) application/cbor" }), "unsupported-protocol"],
  ["accept +cbor with trailing comment refused", headers(captured("bedrock-runtime Converse"), { accept: "application/vnd.amazon+cbor (x)" }), "unsupported-protocol"],
  ["content-type spaces around slash on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": "application / cbor" }), "unsupported-protocol"],
  ["content-type trailing comment on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": "application/cbor (x)" }), "unsupported-protocol"],
  ["content-type comma list on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": "application/json, application/cbor" }), "unsupported-protocol"],
  ["content-type empty on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": "" }), "unsupported-protocol"],
  ["content-type non-CBOR comma list on InvokeModel refused", headers(captured("bedrock-runtime InvokeModel"), { "content-type": "application/json, text/plain" }), "unsupported-protocol"],
  ["content-type application/cbor on query", headers(captured("iam GetRole"), { "content-type": "application/cbor" }), "unsupported-protocol"],
  ["content-type +cbor on json", headers(captured("secretsmanager GetSecretValue"), { "content-type": "application/vnd.aws+cbor" }), "unsupported-protocol"],
  ["content-type application/cbor on rest-json", headers(captured("bedrock-runtime Converse"), { "content-type": "application/cbor" }), "unsupported-protocol"],
  ["content-type application/cbor on non-streaming s3", headers(captured("s3 GetObject"), { "content-type": "application/cbor" }), "content-type"],
  ["non-XML content-type on non-streaming s3 with empty body", headers(captured("s3 DeleteObject"), { "content-type": "application/json" }), "content-type"],
  ["CBOR content-type on S3 PutBucketPolicy string payload", headers(captured("s3 PutBucketPolicy"), { "content-type": "application/cbor" }), "content-type"],
  ["non-JSON content-type on empty-body rest-json", headers(captured("bedrock GetFoundationModel"), { "content-type": "application/cbor" }), "unsupported-protocol"],
  ["non-JSON content-type on empty-body rest-json (form)", headers(captured("bedrock GetFoundationModel"), { "content-type": "application/x-www-form-urlencoded" }), "content-type"],
  ["non-JSON content-type on truncated rest-json", truncated(headers(captured("bedrock-runtime Converse"), { "content-type": "text/plain" })), "content-type"],
  ["RPC v2 path on query", url(captured("iam GetRole"), "https://iam.amazonaws.com/service/IAM/operation/GetRole"), "bad-url"],
  ["RPC v2 path on json", url(captured("secretsmanager GetSecretValue"), "https://secretsmanager.us-east-1.amazonaws.com/service/SecretsManager/operation/GetSecretValue"), "bad-url"],
  ["extra declared header x-amz-acl on query", headers(captured("iam GetRole"), { "x-amz-acl": "public-read" }), "unknown-member"],
  ["extra declared header x-amz-copy-source on ec2", ec2("Action=DescribeInstances&Version=2016-11-15", { ...form, "x-amz-copy-source": "b/k" }), "unknown-member"],
  ["extra declared header x-amz-meta-a on json", headers(captured("secretsmanager GetSecretValue"), { "x-amz-meta-a": "v" }), "unknown-member"],
  ["extra declared header x-amz-checksum-crc32 on json", headers(captured("ssm GetParameter"), { "x-amz-checksum-crc32": "AAAAAA==" }), "unknown-member"],
  ["extra declared header x-amzn-bedrock-trace on query", headers(captured("iam GetRole"), { "x-amzn-bedrock-trace": "ENABLED" }), "unknown-member"],
  ["x-amz-target with form Action on query", headers(captured("iam GetRole"), { "x-amz-target": "secretsmanager.GetSecretValue" }), "x-amz-target"],
  ["uppercase header key", headers(captured("iam GetRole"), { "X-Amz-Target": "secretsmanager.GetSecretValue" }), "bad-header"],
  ["header key with trailing space", headers(captured("iam GetRole"), { "x-amz-meta-a ": "v" }), "bad-header"],
  ["header value with NUL", headers(captured("s3 PutObject"), { "x-amz-meta-a": "a\x00b" }), "bad-header"],
  ["header value with SOH", headers(captured("s3 PutObject"), { "x-amz-meta-a": "a\x01b" }), "bad-header"],
  ["header value with tab", headers(captured("s3 PutObject"), { "x-amz-meta-a": "a\tb" }), "bad-header"],
  ["header value with DEL", headers(captured("s3 PutObject"), { "x-amz-meta-a": "a\x7fb" }), "bad-header"],
  ["header value with leading space", headers(captured("s3 PutObject"), { "x-amz-meta-a": " v" }), "bad-header"],
  ["header value with trailing space", headers(captured("s3 PutObject"), { "x-amz-meta-a": "v " }), "bad-header"],
  ["aws-chunked on S3 PutObject", headers(captured("s3 PutObject"), { "content-encoding": "gzip, AWS-Chunked" }), "content-encoding"],
  ["form parameter name with encoded CTL", iam("Action=GetRole&Version=2010-05-08&Role%0AName=ci"), "bad-encoding"],
  ["form parameter name with encoded space", iam("Action=GetRole&Version=2010-05-08&Role%20Name=ci"), "bad-encoding"],
  ["form parameter name with + space", iam("Action=GetRole&Version=2010-05-08&Role+Name=ci"), "bad-encoding"],
  ["form parameter name with DEL", iam("Action=GetRole&Version=2010-05-08&Role%7FName=ci"), "bad-encoding"],
  ["form parameter value with NUL", iam("Action=GetRole&Version=2010-05-08&RoleName=ci%00x"), "bad-encoding"],
  ["form parameter case-folded duplicate", iam("Action=GetRole&Version=2010-05-08&RoleName=a&rolename=b"), "case-variant"],
  ["query parameter name with encoded CTL", s3("GET", "/?list-type=2&pre%09fix=a"), "bad-encoding"],
  ["query parameter name with encoded space", s3("GET", "/?list-type=2&pre%20fix=a"), "bad-encoding"],
  ["query parameter value with NUL", s3("GET", "/?list-type=2&prefix=a%00b"), "bad-encoding"],
  ["query parameter case-folded duplicate", url(captured("bedrock ListFoundationModels"), "https://bedrock.us-east-1.amazonaws.com/foundation-models?byProvider=a&ByProvider=b"), "case-variant"],
  ["mismatched signing.service", { ...captured("iam GetRole"), signing: { service: "sts", region: "us-east-1", service_model: "iam" } }, "no-service-model"],
]

describe("hostile requests are Unclassified with their rule's code", () => {
  it.each(corpus)("%s", (_, c, code) => {
    assert.strictEqual(outcome(c), code)
  })

  it("accepts valid RFC 9110 wildcard and AWS media ranges", () => {
    const ok = readAwsCall(
      headers(captured("s3 GetObject"), {
        accept: "*/*, application/*, application/json, application/x-amz-json-1.1, application/vnd.amazon.eventstream, text/xml",
      }),
    )
    assert.isTrue(Result.isSuccess(ok))
    const okList = readAwsCall(headers(captured("iam GetRole"), { accept: "application/json, text/plain" }))
    assert.isTrue(Result.isSuccess(okList))
  })

  it("distinguishes malformed/multi-value media-type guidance from CBOR refusal messages", () => {
    const cborAccept = readAwsCall(headers(captured("iam GetRole"), { accept: "application/cbor" }))
    assert.isTrue(Result.isFailure(cborAccept))
    if (Result.isFailure(cborAccept)) assert.include(cborAccept.failure.message, "CBOR")

    const badAccept = readAwsCall(headers(captured("iam GetRole"), { accept: "application/json (x)" }))
    assert.isTrue(Result.isFailure(badAccept))
    if (Result.isFailure(badAccept)) {
      assert.include(badAccept.failure.message, "RFC 9110 media-range syntax")
      assert.notInclude(badAccept.failure.message, "CBOR")
    }

    const cborCt = readAwsCall(headers(captured("bedrock-runtime InvokeModel"), { "content-type": "application/cbor" }))
    assert.isTrue(Result.isFailure(cborCt))
    if (Result.isFailure(cborCt)) assert.include(cborCt.failure.message, "CBOR")

    const listCt = readAwsCall(headers(captured("bedrock-runtime InvokeModel"), { "content-type": "application/json, text/plain" }))
    assert.isTrue(Result.isFailure(listCt))
    if (Result.isFailure(listCt)) {
      assert.include(listCt.failure.message, "single valid RFC 9110 media type")
      assert.notInclude(listCt.failure.message, "CBOR")
    }

    for (const ct of ["application/cbor, application/json", "application/json, application/cbor"]) {
      const mixedCt = readAwsCall(headers(captured("bedrock-runtime InvokeModel"), { "content-type": ct }))
      assert.isTrue(Result.isFailure(mixedCt), ct)
      if (Result.isFailure(mixedCt)) {
        assert.include(mixedCt.failure.message, "single valid RFC 9110 media type", ct)
        assert.notInclude(mixedCt.failure.message, "CBOR", ct)
      }
    }
  })

  it("a refusal on a secret member names the member, never its value (spar-12 §5.5)", () => {
    const put = captured("secretsmanager PutSecretValue")
    const cases: ReadonlyArray<ReadableCall> = [
      withBody(put, JSON.stringify({ SecretId: "prod/db", SecretBinary: "PLANTED-not-base64!" })),
      withBody(put, JSON.stringify({ SecretId: "prod/db", SecretString: "PLANTED", secretString: "PLANTED" })),
      withBody(put, JSON.stringify({ SecretId: "prod/db", SecretString: "PLANTED", Planted: "PLANTED" })),
      iam("Action=ChangePassword&Version=2010-05-08&OldPassword=PLANTED&NewPassword=PLANTED%zz"),
      iam("Action=ChangePassword&Version=2010-05-08&OldPassword=PLANTED&NewPassword=PLANTED&OldPassword.x=PLANTED"),
    ]
    for (const c of cases) {
      const out = readAwsCall(c)
      assert.isTrue(Result.isFailure(out), bodyText(c))
      if (Result.isFailure(out)) assert.notInclude(out.failure.message, "PLANTED", out.failure.code)
    }
  })

  it("a declared XML body with every predefined entity reads", () => {
    const m = readOk(
      withBody(
        captured("s3 DeleteObjects"),
        '<?xml version="1.0" encoding="UTF-8"?>\n<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">\n  <Object><Key>&lt;&gt;&amp;&quot;&apos; x</Key></Object>\n</Delete>\n',
      ),
    ).members
    assert.deepStrictEqual(m.Delete, { Objects: [{ Key: `<>&"' x` }] })
  })

  it("the deprecated lifecycle and notification operations read as their current ones", () => {
    assert.strictEqual(outcome(s3("GET", "/?lifecycle")), "ok:GetBucketLifecycleConfiguration")
    assert.strictEqual(outcome(s3("GET", "/?notification")), "ok:GetBucketNotificationConfiguration")
    assert.strictEqual(outcome(call("s3", "GET", "https://s3.amazonaws.com/")), "ok:ListBuckets")
  })

  it("a deprecated-schema body whose elements the current shape names reads against the current shape", () => {
    const m = readOk(
      withBody(
        captured("s3 PutBucketLifecycleConfiguration"),
        "<LifecycleConfiguration><Rule><ID>r</ID><Prefix>tmp/</Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>",
      ),
    )
    assert.strictEqual(m.operation.name, "PutBucketLifecycleConfiguration")
    assert.deepStrictEqual(m.members.LifecycleConfiguration, { Rules: [{ ID: "r", Prefix: "tmp/", Status: "Enabled", Expiration: { Days: 1 } }] })
  })

  it("x-id never picks an operation", () => {
    assert.strictEqual(outcome(s3("GET", "/k?x-id=ListParts")), "ok:GetObject")
    assert.strictEqual(outcome(s3("GET", "/k?uploadId=u&x-id=GetObject")), "ok:ListParts")
  })

  it("S3 object writes read without their body, truncated or not", () => {
    const put = readOk(truncated(captured("s3 PutObject")))
    assert.strictEqual(put.operation.name, "PutObject")
    assert.strictEqual(put.members.Body, undefined)
    assert.strictEqual(readOk(truncated(captured("s3 UploadPart"))).operation.name, "UploadPart")
  })

  it("preserves %0A, %0D and %09 in IAM PolicyDocument form values", () => {
    const policy = '{"Version":"2012-10-17",\r\n\t"Statement":[]}'
    const encoded = encodeURIComponent(policy)
    const m = readOk(iam(`Action=PutRolePolicy&Version=2010-05-08&RoleName=ci&PolicyName=p&PolicyDocument=${encoded}`))
    assert.strictEqual(m.members.PolicyDocument, policy)
  })

  it("accepts a single non-CBOR protocol beside smithy-rpc-v2-cbor while still refusing CBOR on the wire", () => {
    const smModel = awsModels.find((m) => m.serviceModel === "secretsmanager")
    if (smModel === undefined) throw new Error("missing secretsmanager model")
    const baseCall = captured("secretsmanager GetSecretValue")
    for (const protocols of [["smithy-rpc-v2-cbor", "json"], ["json", "smithy-rpc-v2-cbor"]]) {
      const model = { ...smModel, protocols }
      const ok = readAwsCall(baseCall, [model])
      assert.isTrue(Result.isSuccess(ok), protocols.join(","))
      if (Result.isSuccess(ok)) assert.strictEqual(ok.success.operation.name, "GetSecretValue")
      for (const bad of [
        headers(baseCall, { "smithy-protocol": "rpc-v2-cbor" }),
        headers(baseCall, { accept: "application/cbor" }),
        headers(baseCall, { "content-type": "application/cbor" }),
      ]) {
        const refused = readAwsCall(bad, [model])
        assert.isTrue(Result.isFailure(refused), protocols.join(","))
        if (Result.isFailure(refused)) assert.strictEqual(refused.failure.code, "unsupported-protocol")
      }
    }
  })

  it("refuses models with conflicting supported protocols, unknown extra protocols, or only CBOR", () => {
    const iamModel = awsModels.find((m) => m.serviceModel === "iam")
    if (iamModel === undefined) throw new Error("missing iam model")
    for (const protocols of [["json", "query"], ["query", "unknown-protocol"], ["smithy-rpc-v2-cbor"], []]) {
      const out = readAwsCall(captured("iam GetRole"), [{ ...iamModel, protocols }])
      assert.isTrue(Result.isFailure(out), protocols.join(","))
      if (Result.isFailure(out)) assert.strictEqual(out.failure.code, "no-service-model")
    }
  })

  it("allows S3 PutBucketPolicy with application/json content-type", () => {
    const put = readOk(headers(captured("s3 PutBucketPolicy"), { "content-type": "application/json" }))
    assert.strictEqual(put.operation.name, "PutBucketPolicy")
  })

  it("allows rest-json application/json; charset=utf-8 content-type", () => {
    const c = readOk(headers(captured("bedrock-runtime Converse"), { "content-type": "application/json; charset=utf-8" }))
    assert.strictEqual(c.operation.name, "Converse")
  })

  it("allows quoted media-type parameters mentioning cbor across RFC 9110 escapes", () => {
    assert.strictEqual(outcome(headers(captured("s3 GetObject"), { accept: 'application/json; profile="a,application/cbor"' })), "ok:GetObject")
    assert.strictEqual(
      outcome(headers(captured("bedrock ListFoundationModels"), { accept: 'application/json; profile="a,application/cbor"' })),
      "ok:ListFoundationModels",
    )
    assert.strictEqual(outcome(headers(captured("s3 GetObject"), { accept: 'application/json; profile="a\\"b,application/cbor"' })), "ok:GetObject")
    assert.strictEqual(
      outcome(headers(captured("s3 GetObject"), { accept: 'application/json; profile="a\\\\\\",application/cbor"' })),
      "ok:GetObject",
    )
    assert.strictEqual(outcome(headers(captured("s3 GetObject"), { accept: ", application/json" })), "ok:GetObject")
    assert.strictEqual(outcome(headers(captured("s3 GetObject"), { accept: "application/json," })), "ok:GetObject")
    assert.strictEqual(outcome(headers(captured("s3 GetObject"), { accept: "application/json, " })), "bad-header")
    assert.strictEqual(outcome(headers(captured("s3 GetObject"), { accept: "application/json; ; q=0.8" })), "ok:GetObject")
    assert.strictEqual(outcome(headers(captured("s3 GetObject"), { accept: 'application/json; profile="a;b"' })), "ok:GetObject")
  })

  it("allows an S3 object key shaped like an RPC v2 path with CBOR content-type", () => {
    const put = readOk(
      s3("PUT", "/service/foo/operation/bar", {
        headers: { "content-type": "application/cbor" },
        body: "cbor",
      }),
    )
    assert.strictEqual(put.operation.name, "PutObject")
  })

  it("a truncated runtime call of bedrock.invoke reads its labels and flags the cut", () => {
    const c = readOk(truncated(captured("bedrock-runtime Converse with s3Location")))
    assert.strictEqual(c.bodyTruncated, true)
    assert.deepStrictEqual(c.members, { modelId: "anthropic.claude-v2" })
    const invoke = readOk(truncated(captured("bedrock-runtime InvokeModel")))
    assert.strictEqual(invoke.bodyTruncated, true)
    assert.deepStrictEqual(invoke.members.body, utf8('{"prompt": "hi"}'))
    assert.strictEqual(readOk(captured("bedrock-runtime Converse")).bodyTruncated, false)
  })
})

/**
 * The `%2F` cases of the proxy process's allowlist
 * (`proxy/internal/allowlist` `TestEncodedSlash`, C40): each path the proxy
 * lets through on a rest-json row reads with the `/` inside its label, and
 * each it refuses the gate refuses too. S3 keeps the refusal.
 */
describe("an encoded / agrees with the proxy process", () => {
  const vectors: ReadonlyArray<readonly [path: string, model: string | undefined]> = [
    [`/model/${arn}/converse`, "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123"],
    ["/model/a%2fb/converse", "a/b"],
    ["/model/a%2Fb%2Fc/converse", "a/b/c"],
    ["/model/%2Fabc/converse", undefined],
    ["/model/abc%2F/converse", undefined],
    ["/model/a%2F%2Fb/converse", undefined],
    ["/model/a%2F..%2Fb/converse", undefined],
    ["/model/a%2F.%2Fb/converse", undefined],
    ["/model/a%2F%2E%2Fb/converse", undefined],
    ["/model/a%5Cb/converse", undefined],
    ["/model/a%252Fb/converse", undefined],
    ["/model/%2F/converse", undefined],
    ["/model/../converse", undefined],
    ["/model//converse", undefined],
    ["/model/a;b/converse", undefined],
  ]

  it.each(vectors)("%s", (path, model) => {
    const c = converse(path)
    if (model === undefined) assert.strictEqual(outcome(c), "bad-encoding")
    else assert.strictEqual(readOk(c).members.modelId, model)
  })

  it("a label with an encoded / still matches one segment", () => {
    assert.strictEqual(
      outcome(converse("/model/arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123/converse")),
      "no-route",
    )
    assert.strictEqual(
      outcome(call("bedrock-runtime", "POST", `${runtime}/model/${arn}/invoke-with-bidirectional-stream`, { body: "x" })),
      "event-stream",
    )
    assert.strictEqual(outcome(call("bedrock-runtime", "POST", `${runtime}/model/${arn}/x/invoke-with-bidirectional-stream`)), "no-route")
  })

  it("the control plane takes one too, and S3 and the RPC hosts never", () => {
    assert.strictEqual(outcome(url(captured("bedrock GetFoundationModel"), "https://bedrock.us-east-1.amazonaws.com/foundation-models/a%2Fb")), "ok:GetFoundationModel")
    assert.strictEqual(outcome(s3("GET", "/a%2fb")), "bad-encoding")
  })
})
