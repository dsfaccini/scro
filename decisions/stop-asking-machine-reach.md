- C-stop-asking-machine-reach [approvals] Every gate's "From now on" drafts offer `thisMachine` (`Only <machine>`, using `when.agent`) before `everyMachine` (`Every machine`), with a one-line reach summary before the pick. — Stops a permanent rule for one machine from silently opening access for every other machine.

- `ruleDraftsWith` and `github/stop-asking.ts` accept optional `machine: "thisMachine" | "everyMachine"`, setting `when.agent` to the lower-cased asking agent id when `thisMachine` is selected (skipped if the agent id is empty or contains `*`).
- `ApprovalOptions.stopAsking` carries `summary` and each rule-based `StopAskingReach` carries `machines` ordered `[thisMachine, everyMachine]`; policy edits that name no rule (`listOwner`) omit `machines`.
- The approval page picks `thisMachine` first, where the reach has it (C-sentence-approval-form).
- `POST /api/approvals/stop-asking` accepts optional `machine`, defaulting to `everyMachine` when omitted for compatibility with existing callers.
