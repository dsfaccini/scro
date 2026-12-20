#!/usr/bin/env node
// The npm package's command: runs the binary from the platform package npm
// installed for this machine, `<this package>-<platform>-<arch>`.
const { spawn } = require("node:child_process")
const manifest = require("./package.json")

const [command] = Object.keys(manifest.bin)
const platformPackage = `${manifest.name}-${process.platform}-${process.arch}`
let binary
try {
  binary = require.resolve(`${platformPackage}/${command}`)
} catch {
  console.error(
    `${command}: ${platformPackage} is not installed. ${command} ships for darwin-arm64, darwin-x64, linux-x64 and linux-arm64 (glibc), and npm skips it when optional dependencies are omitted.`,
  )
  process.exit(1)
}
const child = spawn(binary, process.argv.slice(2), { stdio: "inherit" })
// A terminal's Ctrl-C reaches the binary itself, in the same process group.
// SIGTERM, as an MCP client sends it, reaches only this process.
process.on("SIGINT", () => {})
process.on("SIGTERM", () => child.kill("SIGTERM"))
child.on("error", (error) => {
  console.error(`${command}: ${error.message}`)
  process.exit(1)
})
child.on("exit", (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal)
    process.kill(process.pid, signal)
  }
  process.exit(code ?? 1)
})
