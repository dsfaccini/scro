#!/usr/bin/env bash
set -euo pipefail

candidate=${1:?Pass the candidate checkout path}
candidate=$(cd "$candidate" && pwd)
suite=$(cd "$(dirname "$0")" && pwd)
bun_binary=$(realpath "$(command -v bun)")

printf 'Checker revision: %s\nCandidate revision: %s\n' \
    "$(git -C "$suite" rev-parse HEAD)" "$(git -C "$candidate" rev-parse HEAD)"
"${JAVA:-java}" -version
lean --version
bun --version
sh "$suite/tla/run.sh"

candidate_io=$(mktemp -d)
trap 'rm -rf "$candidate_io"' EXIT

lean --run "$suite/policy/Policy.lean" > "$candidate_io/expected.jsonl"
bun "$suite/policy/compare.ts" inputs "$candidate_io/expected.jsonl" > "$candidate_io/inputs.jsonl"

# Give the evaluator inputs only. The host checks its replies against Lean's
# expectations after the candidate process exits.
if ! docker run --rm -i \
    --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    --user "$(id -u):$(id -g)" --env HOME=/tmp --workdir /candidate/gate \
    --mount "type=bind,src=$bun_binary,dst=/bin/bun,readonly" \
    --mount "type=bind,src=$candidate,dst=/candidate,readonly" \
    --mount "type=bind,src=$suite/policy/evaluate.ts,dst=/policy/evaluate.ts,readonly" \
    ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 \
    /bin/bun /policy/evaluate.ts /candidate \
    < "$candidate_io/inputs.jsonl" > "$candidate_io/actual.jsonl" 2> "$candidate_io/evaluator.log"; then
    echo "The isolated policy evaluator failed." >&2
    exit 1
fi
bun "$suite/policy/compare.ts" check "$candidate_io/expected.jsonl" "$candidate_io/actual.jsonl"
