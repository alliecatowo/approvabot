export function GET() {
  const slug = encodeURIComponent(process.env.GITHUB_APP_SLUG ?? "approvabot");
  const source = "https://github.com/alliecatowo/approvabot";
  const guide = source + "/blob/main/docs/portable.md";
  return new Response(`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ApprovaBot · Open-source pull request reviews</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#fffaf7;color:#291d2f;font:17px/1.55 system-ui,sans-serif}
main{max-width:1060px;margin:auto;padding:0 5vw}nav,header,footer{display:flex;align-items:center;gap:24px}
nav,footer{padding:24px 0;font-size:15px}nav b{font-size:20px;margin-right:auto}a{color:#833257;text-underline-offset:4px}
header{padding:70px 0;justify-content:space-between}header div{max-width:580px}img{width:29%;border-radius:50%;background:#fbd9e6}
h1{font-size:clamp(42px,6vw,76px);line-height:1;letter-spacing:-.06em;margin:0}h1 span{color:#a63761}
header p{font-size:20px;margin:26px 0}.cta{display:inline-block;background:#321f36;color:white;text-decoration:none;padding:13px 20px;border-radius:9px;margin-right:18px}
section{border-top:1px solid #dccdd2;padding:22px 0}article{display:grid;grid-template-columns:1fr 2fr;gap:22px;align-items:baseline}article p{margin:6px 0 22px}h2,h3{letter-spacing:-.03em}
code{background:#f5e7ec;padding:3px;border-radius:5px}footer{flex-wrap:wrap}
@media(max-width:680px){header{padding:30px 0;flex-direction:column-reverse;align-items:start}img{width:110px}article{display:block}nav{gap:12px}h3{margin-bottom:4px}}
</style></head><body><main>
<nav><b>ApprovaBot</b><a href="${guide}">Docs</a><a href="${source}">GitHub ↗</a></nav>
<header><div><h1>Get to approval.<br><span>Get it shipped.</span></h1>
<p>Find the defects worth fixing. Get a suggestion on the line that matters, reply in the thread, and push a fix for ApprovaBot to check.</p>
<a class="cta" href="${guide}">Set up Actions</a><a href="https://github.com/apps/${slug}/installations/new">Install the App</a></div>
<img src="https://avatars.githubusercontent.com/in/6292650?v=4" alt="ApprovaBot cat" width="280" style="height:auto"></header>
<section><h2>Where should reviews run?</h2>
<article><h3><a href="${guide}#github-actions">GitHub Actions</a></h3><p>Use your runners and your Claude, OpenAI or Gemini access. No webhook server needed. Each run uses runner time and model usage.</p></article>
<article><h3><a href="${guide}#docker">Your infrastructure</a></h3><p>Run one review per container from CI. Choose the provider order and preview results before posting.</p></article>
<article><h3><a href="${source}#running-your-own">GitHub App</a></h3><p>Install across repositories. The hosted App receives GitHub events and posts reviews under its own identity.</p></article></section>
<section><h2>When a provider runs out of credits</h2><p>Set <code>providers: claude,codex,gemini</code> in the Action. On a confirmed quota or rate limit, the next configured provider gets the same diff. One review names the provider and commit.</p>
<p>To request a review, comment <code>@approvabot review</code>. Portable reviews are advisory. Your branch rules still decide when a PR can merge.</p></section>
<footer><a href="${guide}#credentials">Authentication</a><a href="${guide}#costs">Costs</a><a href="${source}/blob/main/docs/roadmap.md">Roadmap</a></footer>
</main></body></html>`, { headers: { "content-type": "text/html; charset=utf-8" } });
}
