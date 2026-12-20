import { quoteSuppliedText } from "../intent-schema"
import { boundText } from "../render-model"
import type { FlyFinding } from "./classified"

const maxFindingText = 4096

export const findingText = (finding: FlyFinding): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "exec-command":
      return { label: "Command", text: `runs ${quoteSuppliedText(finding.command)}` }
    case "image":
      return { label: "Image", text: `the Machines run ${quoteSuppliedText(finding.image)}` }
    case "secret-names":
      return { label: "Secrets", text: finding.names.length === 0 ? "names no secret scro could read" : finding.names.map(quoteSuppliedText).join(", ") }
    case "public-ip":
      return { label: "Public address", text: `allocates a public ${finding.type} address: the app is reachable from the internet` }
    case "body-not-read":
      return { label: "Body not read past 64 KiB", text: "the body is longer than the 64 KiB scro reads, so what it names past the cut is unseen" }
    case "no-snapshots":
      return { label: "No snapshots", text: "the volume keeps no snapshot, so nothing restores it" }
  }
}

export const signedFindingText = (text: string): string => boundText(text, maxFindingText)

export const findingFits = (finding: FlyFinding): boolean => {
  const { text } = findingText(finding)
  return signedFindingText(text) === text
}
