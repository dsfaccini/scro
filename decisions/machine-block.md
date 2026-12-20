- C-machine-block [vault] The lock icon on a machine's or a cloud job's card blocks it for an hour: the proxy process refuses every request that would use a credential. Starting a block takes no passkey; lifting it early takes one that unlocks. An approval only links to the machine. — Denying one request must never stop a whole machine, and stopping one must be quick.

Asked for by the product owner on 2026-12-10. A block sat among an approval's ways to say no, and stopped only what a gate decides, so a machine's ungated keys went on.

The proxy process keeps the blocks in `blocks.json`, outside `state.json`: a block starts with no passkey, so nothing could vouch for it there, and an earlier build still opens `state.json` (C492). It checks for one before a request and again before it attaches the credential. The gate process copies the blocks from the vault state read, shows them, denies what the blocked machine has waiting and ends what it is allowed for now (C226), within a minute.

The vault page blocks with no passkey and while locked, since a block only narrows. `POST /v1/blocks` takes only the `application/json` content type, so a page of a sibling host, whose requests carry the read cookie, cannot send one. A lift is the action `block.lift`.

A refusal names the block's end in UTC rounded up to the minute, so an agent that retries at the time it read is past it. A block is amber, not red: the Block button and an approval tap's line about a block use the warning tokens.

A cloud job's lock icon asks whether to block every run or one connected run. The card shows how long a block still holds, and keeps its height. The gate app's Unblock and an approval's link open `#machine=<name>` on the vault page, which marks the card and blocks nothing by itself.

Partly supersedes gate D108 and D210, which put the block among an approval's ways to say no, and C447, whose demo ended with a block. The glossary's agent block and instance block are one term now, block: of a whole machine or cloud job, or of one run. Other entries that still say agent block, such as C551, C552 and C555, mean a block of a whole machine or cloud job.
