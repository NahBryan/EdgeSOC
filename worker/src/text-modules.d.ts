// Wrangler bundles *.txt files as Text modules (default rule), imported as a string.
declare module "*.txt" {
  const content: string;
  export default content;
}
