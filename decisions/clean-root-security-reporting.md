- C-clean-root-security-reporting [docs] The clean public repository reports vulnerabilities through GitHub's private reporting form and omits tracked advisory records — pre-launch releases have no external users yet, so advisories resume once people use it.

`SECURITY.md` points reporters to GitHub's private vulnerability reporting form (`/security/advisories/new`). `gate/docs/security-advisories.md` and the docs site's `reference/security-advisories` page, `llms.txt` question, and `llms-*.txt` references are omitted from the clean root and stay on the private archive.

`CHANGELOG.md` keeps release notes, upgrade steps, and plain-language security-fix summaries without advisory-record links. This launch exception partly supersedes C301; the original C301 entry stays intact in `DECISIONS-HISTORY.md`.
