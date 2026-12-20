/** Vite's `?raw` import: the file's text. Tests use it to read the vendored GitHub schema and `docs/actions.md`. */
declare module "*.graphql?raw" {
  const text: string
  export default text
}

declare module "*.md?raw" {
  const text: string
  export default text
}
