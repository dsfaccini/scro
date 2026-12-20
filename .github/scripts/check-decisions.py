"""Checks the decision log's shape (AGENTS.md, "Decisions").

A decision is a file of its own, decisions/<name>.md, so branches that each add
one merge without a conflict. Its first line is the decision and why, short
enough that an agent can read every decision before it changes the code; the
rest is its details. DECISIONS.md and DECISIONS-HISTORY.md hold the numbered
entries from before, and take no new decision.
"""

import re
import sys
from pathlib import Path

LIMIT = 400
LAST = 568
ENTRY = re.compile(r"^- C(\d+) ")
NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+){1,4}")
root = Path(__file__).resolve().parents[2]
folder = root / "decisions"
superseded = folder / "superseded"
errors = []


def numbers(name: str) -> list[tuple[int, str]]:
    lines = (root / name).read_text().splitlines()
    return [(int(m.group(1)), line) for line in lines if (m := ENTRY.match(line))]


active = numbers("DECISIONS.md")
history = numbers("DECISIONS-HISTORY.md")

for n, line in active:
    if len(line) > LIMIT:
        errors.append(
            f"DECISIONS.md C{n} is {len(line)} characters, over {LIMIT}. Keep the decision and why it holds"
            f" (aim for 300 characters), and put the rest under C{n} in DECISIONS-HISTORY.md."
        )

for name, entries in (("DECISIONS.md", active), ("DECISIONS-HISTORY.md", history)):
    seen = [n for n, _ in entries]
    for a, b in zip(seen, seen[1:]):
        if b <= a:
            errors.append(f"{name}: C{b} follows C{a}. Keep each file in C order, each number once.")
    for n in seen:
        if n > LAST:
            errors.append(f"{name}: C{n} is a new number. Move the entry to a file, decisions/<name>.md (AGENTS.md, Decisions).")

for name in ("DECISIONS.md", "DECISIONS-HISTORY.md"):
    for line in (root / name).read_text().splitlines():
        if line.startswith("- C-"):
            errors.append(f"{name}: {line[:60]}… is a new decision. Move it to a file, decisions/<name>.md (AGENTS.md, Decisions).")

both = {n for n, _ in active} | {n for n, _ in history}
missing = sorted(set(range(1, max(both) + 1)) - both)
if missing:
    errors.append(
        "No entry for " + ", ".join(f"C{n}" for n in missing)
        + ". Every C number is in DECISIONS.md, in DECISIONS-HISTORY.md, or in both."
    )

for path in sorted(folder.rglob("*")):
    where = path.relative_to(root)
    if path == superseded:
        continue
    if path.parent not in (folder, superseded) or path.suffix != ".md" or not NAME.fullmatch(path.stem):
        errors.append(f"{where}: name a decision's file decisions/<name>.md, two to five lowercase words joined by hyphens.")
        continue
    lines = path.read_text().splitlines() or [""]
    first = lines[0]
    if not re.match(rf"- C-{path.stem} \[[^\]]+\] \S", first):
        errors.append(f"{where}: start its first line with `- C-{path.stem} [area] `, then the decision and why.")
    if len(lines) > 1 and lines[1].strip():
        errors.append(f"{where}: put the decision on the first line alone, then a blank line, then the details.")
    if any(line.startswith("- C-") for line in lines[1:]):
        errors.append(f"{where}: give each decision a file of its own.")
    if path.parent == superseded:
        if "(superseded by C-" not in first:
            errors.append(f"{where}: end its first line with `(superseded by C-<name>)`.")
        if (folder / path.name).exists():
            errors.append(f"{where}: decisions/{path.name} has the same name. Rename the newer one.")
    else:
        if "(superseded by C-" in first:
            errors.append(f"{where}: move it to decisions/superseded/, since a later decision replaces all of it.")
        if len(first) > LIMIT:
            errors.append(
                f"{where}: its first line is {len(first)} characters, over {LIMIT}. Keep the decision and why it"
                " holds (aim for 300 characters), and put the rest below a blank line."
            )

for e in errors:
    print(e)
sys.exit(1 if errors else 0)
