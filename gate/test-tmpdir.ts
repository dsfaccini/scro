import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

// Tests make their temp folders under os.tmpdir() and do not remove them. The
// workers start after this setup, so they inherit one folder per run, removed
// when the run ends.
export default () => {
  const dir = mkdtempSync(join(tmpdir(), "scro-test-"))
  process.env["TMPDIR"] = dir
  return () => rmSync(dir, { recursive: true, force: true })
}
