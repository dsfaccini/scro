- C-r2-s3-uploads [cloudflare,proxy,gate] Large R2 uploads go to R2's S3 host under the preset `cloudflare-r2` and the gate `cloudflare`: five create-only upload requests, grants for the parts of one upload id alone, and bodies streamed against a declared SHA-256 — so an agent can upload any size, replaces or deletes nothing, and holds no key.

Design: `docs/design/cloudflare.md` §7.8. C341 still refuses the R2 keys an agent sends as headers, on this host too.

- `PutObject` and `CompleteMultipartUpload` need `If-None-Match: *`. Every request but those two, `CreateMultipartUpload`, `UploadPart` and `AbortMultipartUpload` is refused.
- An `r2.upload_part` approval opens on its grant at the cap, 1 h and 1,000 uses, since one upload sends many parts. The grant pins the account, bucket, object key and upload id at the width `exact`. It does not pin each part's digest: the agent declares that digest, the proxy process checks the bytes against it, and the parts become an object only through a completion with its own approval.
- A streamed approval signs the plain SHA-256 the agent declared. This is the one exception to C86 and C87, which keep only `body_hmac` of a body: a streamed call's HMAC covers no body, and the digest is what the proxy process enforces.
- The proxy process withholds the last read of a body whose bytes do not match, so R2 gets fewer bytes than the `Content-Length` and stores nothing.
- The R2 hosts stay off the sigv4 host table, so nothing it decides applies to them, and an AWS credential never attaches there.
- Tests: `proxy/internal/proxy/r2_test.go`, `gate/packages/core/src/cloudflare/r2-s3.test.ts`, `gate/e2e/src/cloudflare.test.ts` scenarios p to t.
