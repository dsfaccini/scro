- C-aws-ec2-grant-settings [aws] A grant on an EC2 data read, tag, instance, storage or network request repeats that request with the same settings and region only, for at most 1 h or 15 min — a target list leaves out ids, sizes and address ranges, so a wider grant could launch or open what the person never saw.

Details:
- `ec2.data_read` and `ec2.tag_write` cap at 1 h and 20 uses; `ec2.instance_write`, `ec2.storage_write` and `ec2.network_write` at 15 min and 10 uses. `ec2.policy_write`, `ec2.key_pair_write` and `ec2.key_pair_mint` get no grant.
- The classifier lists every member of the request as the fact `settings` (`ec2Settings` in `classify/index.ts`), less idempotency tokens, `DryRun`, `MaxResults` and `NextToken`. A grant covers a call only when the lists are equal.
- A request gets no `settings`, and so no grant, when it opens a port to the internet, carries a secret member such as `UserData`, launches from a launch template or an SSM parameter, names an S3 bucket or a URL, names several targets, or has over 32 settings or 2048 bytes of them. What a template, parameter, object or page holds can change after the approval, and no lookup checks who owns a bucket EC2 writes to.
- "To the internet" is a security group ingress rule with prefix length 0. The person sees any other range in full, and a grant repeats only that range.
- Tracked teardown, a grant to delete what a request just created, is not built for EC2 (#360): the proxy process reads created ids from JSON answers, and EC2 answers in XML.
