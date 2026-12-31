- C-aws-s3-upload-grants [aws] A grant on an S3 upload covers the calls that upload an object, whole or in parts, and scro reads the bucket's ACL to confirm its owner when the request names none — the AWS CLI sends one file as many calls and names no owner, and a grant must still never reach another account's bucket.

Details:
- An `object.put` grant from `PutObject`, `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload` or `AbortMultipartUpload` signs `operationMatch: "upload"` (`uploadOperations` in `gate/packages/core/src/aws/grant.ts`) and covers all five on its key or key prefix; from a call that only creates (`If-None-Match: *`), it covers only calls that do the same. `CopyObject`, `UploadPartCopy`, tagging, restore and rename keep their one operation. A grant without the member stays on its one operation.
- The owner check (`ownedBucket` in `lookup.ts`) runs only for a call whose one ask is an S3 object action that a grant cap allows, and only when the request names no owner. It fetches `GetBucketAcl` with the credential's account as `x-amz-expected-bucket-owner`; S3 refuses it for a bucket of another account.
- Each call a grant could cover is checked again, so a bucket that changes hands leaves the grant. A failed check never denies: the call asks, without a grant. The check is not part of the re-check at the retry, so an approval of one request holds whichever way it answers.
- Each call spends one use, so the cap of 50 uses carries about 380 MiB at the CLI's default 8 MiB parts. The person can raise the cap on the policy page to 250 uses; scro raises no default here.
- The confirmed owner reaches grants and the approval page only. An `allow` rule still needs the expected owner in the request.
- The stored key needs `s3:GetBucketAcl` for the check.
- Tests: `grant-offer.test.ts` signs each width an approval offers and checks that it covers a repeat of its own request.
