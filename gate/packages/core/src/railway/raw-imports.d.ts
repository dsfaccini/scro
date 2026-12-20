/** Vite's `?raw` import of a JSON file: its text. Tests use it to hash the vendored `environment.schema.json`. */
declare module "*.json?raw" {
  const text: string
  export default text
}
