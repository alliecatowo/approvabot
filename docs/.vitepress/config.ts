import { defineConfig } from "vitepress";

// GitHub Pages serves project sites under /<repo>/. Set DOCS_BASE=/ for a custom domain.
export default defineConfig({
  title: "ApprovaBot",
  description: "Pull request reviews by Claude that count: Claude Code's /code-review, posted as a GitHub App.",
  base: process.env.DOCS_BASE ?? "/approvabot/",
  cleanUrls: true,
  lastUpdated: true,
  srcExclude: ["README.md"],
  themeConfig: {
    nav: [
      { text: "Guide", link: "/guide/how-it-works" },
      { text: "Self-host", link: "/guide/self-host" },
      { text: "Security", link: "/guide/security" },
    ],
    sidebar: [
      {
        text: "Guide",
        items: [
          { text: "How it works", link: "/guide/how-it-works" },
          { text: "Self-host", link: "/guide/self-host" },
          { text: "Permissions", link: "/guide/permissions" },
          { text: "Making its approval required", link: "/guide/required-approval" },
          { text: "Auto-merge on approve", link: "/guide/auto-merge" },
          { text: "Security", link: "/guide/security" },
        ],
      },
      {
        text: "Reference",
        items: [{ text: "Vercel to Claude identity federation", link: "/vercel-wif" }],
      },
    ],
    socialLinks: [{ icon: "github", link: "https://github.com/alliecatowo/approvabot" }],
    editLink: { pattern: "https://github.com/alliecatowo/approvabot/edit/main/docs/:path" },
    footer: { message: "Licensed under MIT or Apache-2.0." },
    search: { provider: "local" },
  },
});
