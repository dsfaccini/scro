/** A Markdown file imported `with { type: "text" }`: its text, which bun build embeds in the binary. */
declare module "*.md" {
  const text: string
  export default text
}
