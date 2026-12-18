export function GET() {
  const slug = process.env.GITHUB_APP_SLUG ?? "approvabot";
  const install = `https://github.com/apps/${encodeURIComponent(slug)}/installations/new`;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ApprovaBot</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#1f2328}a.button{display:inline-block;background:#1f883d;color:#fff;padding:.6rem 1rem;border-radius:6px;text-decoration:none;font-weight:600}code{background:#f6f8fa;padding:.1rem .3rem;border-radius:4px}</style></head>
<body><h1>ApprovaBot</h1><p>Advisory pull request reviews by Claude, posted as <code>${slug}[bot]</code>. It comments; it never blocks, approves or merges.</p>
<p><a class="button" href="${install}">Install on GitHub</a></p>
<p>Re-run a review by commenting <code>@approvabot review</code> or re-running the <b>ApprovaBot</b> check. Source: <a href="https://github.com/alliecatowo/approvabot">alliecatowo/approvabot</a>.</p></body></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
}
