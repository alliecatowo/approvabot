---
layout: page
title: ApprovaBot
pageClass: ab-page
sidebar: false
---

<h1>Code review by Claude, as a review that counts.</h1>
<p class="ab-lede">ApprovaBot is a GitHub App that runs Claude Code's own <code>/code-review</code> on every pull request and submits the result as a real review. It approves when Claude Code finds nothing important and requests changes when it does, so a ruleset that requires one approval can rely on it.</p>
<div class="ab-actions">
  <a class="ab-primary" href="./guide/self-host">run your own</a>
  <a href="./guide/how-it-works">how it works</a>
  <a href="https://github.com/alliecatowo/approvabot">github</a>
</div>

<pre class="ab-flow">push / @approvabot review
   │
   ▼
Vercel function ──▶ Vercel Sandbox: git clone, claude -p "/code-review base..head"
   ▲                                             │
   └──── APPROVE  /  REQUEST_CHANGES ◀───────────┘ findings, inline on the diff</pre>

## what you get

<dl class="ab-facts">
<div><dt>Stock Claude Code</dt><dd>No prompt of ours, no config file, no finding caps. Claude Code's built-in <code>/code-review</code> reads the repository and follows your <code>CLAUDE.md</code> and <code>REVIEW.md</code>, as it would on your machine.</dd></div>
<div><dt>A verdict, not a comment</dt><dd><b>APPROVE</b> when nothing important was found, <b>REQUEST_CHANGES</b> otherwise. Nits and pre-existing bugs are reported but never block.</dd></div>
<div><dt>Fails closed</dt><dd>A review that errors or times out submits nothing, so it never approves by accident. Its own approvals of older commits are dismissed when you push.</dd></div>
<div><dt>Remembers its comments</dt><dd>Each run rechecks ApprovaBot's open threads against the new code. Fixed ones get a reply and are resolved; the rest aren't posted again.</dd></div>
<div><dt>No secrets in the sandbox</dt><dd>The review runs in a throwaway microVM that can only reach the Claude API. Credentials are added at the network edge, and the reviewed code never sees them.</dd></div>
<div><dt>No Anthropic key at all</dt><dd>Claude access uses Workload Identity Federation with Vercel's OIDC token, so the only secrets are the GitHub App's, held in Vercel.</dd></div>
</dl>

## when it runs

Same-repository pull requests, when they are opened, pushed to, reopened or marked ready for review. Drafts and forks are skipped: fork content could try to talk the reviewer into approving, so forks still need a human. Owners, members and collaborators can comment `@approvabot review`, or re-run the **ApprovaBot** check, to review again on demand.

## coming next <span class="ab-status">in review</span>

[approvabot#27](https://github.com/alliecatowo/approvabot/pull/27) is not deployed yet. It adds three things:

- **Auto-merge on approve.** It turns on GitHub auto-merge when it approves, and only where your branch requires status checks.
- **One verdict per commit.** A push and an `@approvabot review` comment that arrive together give a single verdict.
- **Reads maintainer replies.** Re-reviews read replies from people with write access, and drop a comment a reply shows to be wrong.

See [Auto-merge on approve](./guide/auto-merge).

## get it

The hosted ApprovaBot App is private for now, so the way to use it is to [run your own](./guide/self-host). That takes a Vercel project, a GitHub App made by one script, and a Workload Identity rule in the Claude Console. Licensed under MIT or Apache-2.0.
