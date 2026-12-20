- C-decision-files [repo] A new decision is a file of its own, `decisions/<name>.md`, cited as `C-<name>`; C1 to C568 keep their numbers and their two logs — branches that each log a decision merge without a conflict, so none loses a CI run to renumbering.

Every branch used to append to the end of `DECISIONS.md` and `DECISIONS-HISTORY.md` under the next free number. Two branches then always conflicted, even with different numbers, and a merge of `main` to resolve that reran every check of the pull request, the seam e2e's 15 minutes included. On 2026-12-10, 13 such merges had a conflict, 8 of them in those two files alone.

Handing out the numbers would not help, since the files would still conflict. Numbering after the merge would need a push to `main` for each pull request. A name needs neither, and two branches that pick the same one get a conflict in that file.

`.github/scripts/check-decisions.py` checks the files. `site/scripts/prose.ts` drops the ids from published pages.
