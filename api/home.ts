/** The App's home page is the docs site. */
export const DOCS_URL = "https://alliecatowo.github.io/approvabot/";

export function GET() {
  return Response.redirect(DOCS_URL, 302);
}
