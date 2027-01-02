- C-approval-notice-deadline [notify] A machine's batched approval notice goes out 20 s before the earliest hold in the batch ends, or when the minute ends if that is sooner; a machine sends at most two approval notices in any 60 s, over every gate — so the person can still approve while the call waits, and a busy agent cannot flood the phone.

Partly supersedes gate D238, whose one notice a minute relied on GitHub's 90 s hold. Cloudflare, Railway, MCP and Postgres calls hold for 50 s and Slack's for 25 s, so a notice at the minute's end came after the call had given up.

- The first approval in a minute still notifies at once. GitHub's 90 s hold and AWS's, which holds no call, never bring a batch forward.
- One notice names every pending request of the machine, so a short hold takes the longer ones of its batch along.
- When both notices are spent, the next goes out as soon as 60 s have passed since the older one, which can leave less than 20 s. When a third could not go out before the hold ends, the hold moves nothing: the approval shows under Waiting, and the next batch announces it if it is still pending.
- The gate reads which approvals are pending when a batch falls due. An approval settled by then sends nothing and brings nothing forward.
- The notice the gate sends after a restart (C264) stands outside this count.
- Holds keep their lengths. Proposals and key notices keep one notice a minute.
- The decisive instant for both approval and hold deadlines is the wall-clock sample taken inside the consume SQLite transaction immediately after final policy, authority, idempotency, and intent validation, right before the `Consume` `UPDATE` (both in `flow.ts` `consumeApproved` and `authorize-action.ts` `consumeAndDispatchInTx`). A wall-clock advance past either deadline before that sample aborts consumption without dispatching; once that post-validation wall-clock decision passes and the transaction commits, that decision governs even if the wall clock crosses the deadline immediately after the sample.
- `ApprovalNotices.opened` requires the gate module's `holdMillis`, so a new gate cannot leave it out. Tests: `gate/apps/web/src/server/notify/approval-notices.test.ts` and `gate/apps/web/src/server/suspend-deadlines.test.ts`.
