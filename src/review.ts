import {buildContext} from "./context.js";
import { stackParent, readStack, stackConfig, stackKey, stackLabel, eligibleLayer, lowerApprovals } from "./stack.js";
import { createHash } from "node:crypto";
import { durable, enqueue, type Snapshot, type FileChange } from "./jobs.js";
import { nativeComparison } from "./native.js";
import { nativeTotals } from "../portable/native.mjs";
import { prepareFiles } from "../portable/coverage.mjs";
import { assess,review as advisoryReview } from "../portable/review.mjs";
import type { ReviewResult } from "./sandbox.js";
import type { App } from "octokit";
import { claudeAccessToken } from "./anthropic.js";
import { disableAutoMerge, enableAutoMerge } from "./automerge.js";
import { parsePatch } from "./diff.js";
import { leaderOf } from "./lock.js";
import { findingTitle, cleanBody, commentBody, isImportant, reviewBody, sortFindings, titleOf, type Stats } from "./render.js";
import { reviewInSandbox, type Finding } from "./sandbox.js";

export const CHECK_NAME = "ApprovaBot";
type Octokit = import("octokit").Octokit;
/** An in-progress check run older than this belongs to a run that died; it no longer holds the commit. */
const baseStamp = (base: { ref: string; sha: string }) =>
  `<!-- approvabot:base:${Buffer.from(base.ref).toString("base64url")}:${base.sha} -->`;
const BODY_BLOCK = "<!-- approvabot:body-block -->";
const STALE_RUN_MS = 15 * 60 * 1000;

export interface ReviewRequest {
  app: App;
  installationId: number;
  slug: string;
  owner: string;
  repo: string;
  pull: number;
  trigger: string;
  autoMerge?: boolean;
  order?: string;
  resume?: Snapshot;
  advisoryOrder?: string;
  replyTo?: number;
  deadlineMs: number;
  log?: (msg: string, extra?: Record<string, unknown>) => void;
}

export async function runReview(req: ReviewRequest) {
  const { owner, repo, pull } = req;
  // Logins are built from the bare app slug, even if it was configured as "<slug>[bot]".
  const slug = req.slug.replace(/\[bot\]$/, "");
  const log = req.log ?? (() => {});
  const octokit = await req.app.getInstallationOctokit(req.installationId);
  const { data: pr } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
  const scope = [owner, repo, pull, pr.head.sha, pr.base.sha, pr.base.ref,req.advisoryOrder?"advisory":"review"].join(":");
  if(req.resume && (req.resume.scope!==scope || pr.state!=="open" || pr.draft)){
    await octokit.rest.checks.update({owner,repo,check_run_id:req.resume.checkId,status:"completed",conclusion:"neutral",output:{title:"Superseded review",summary:"The pull request changed while reviewing."}});
    return {status:"superseded" as const};
  }
  if (pr.state !== "open" || pr.draft || !pr.head.repo || pr.head.repo?.full_name !== pr.base.repo.full_name) return { status: "skipped" as const };
  const headSha = pr.head.sha;
  // Only the named account opted in. Never touch other maintainers' requests.
  const personal = req.autoMerge && owner === process.env.APPROVABOT_APP_ONLY_OWNER &&
    pr.auto_merge?.enabled_by?.login === owner;
  if (!req.resume && req.trigger === "personal auto-merge" && !personal) return {status:"skipped" as const};
  if (personal) {
    await octokit.graphql(`mutation($id:ID!){disablePullRequestAutoMerge(input:{pullRequestId:$id}){clientMutationId}}`, {id:pr.node_id});
    log("disabled owner auto-merge");
  }

  if (!req.resume && req.replyTo && !req.advisoryOrder && !(await openBotThreads(octokit, owner, repo, pull, slug)).some(t=>t.commentId===req.replyTo)) return {status:"skipped" as const};
  const { data: check } = req.resume ? {data:{id:req.resume.checkId}} : await octokit.rest.checks.create({
    owner, repo, name: CHECK_NAME + " queue", external_id: scope, head_sha: headSha, status: "in_progress",
    output: { title: "Reviewing…", summary: `ApprovaBot is reviewing this pull request (triggered by ${req.trigger}).` },
  });
  let promoted = false;
  const blocked = req.autoMerge || req.order ? "failure" : "neutral";
  const complete = (conclusion: "success" | "neutral" | "failure", title: string, summary: string) =>
    octokit.rest.checks.update({ owner, repo, check_run_id: Number(check.id), status: "completed", conclusion, output: { title, summary } });

  // Set once the review is on the PR, so a later failure isn't reported as "nothing submitted".
  let submitted: { event: "APPROVE" | "REQUEST_CHANGES"; findings: number } | undefined;
  // Another delivery for this same commit may already be reviewing it (a push and an
  // `@approvabot review` comment often arrive together). Only the oldest run goes on.
  const yieldTo = async () => {
    const runs = await octokit
      .paginate(octokit.rest.checks.listForRef, { owner, repo, ref: headSha, filter: "all", per_page: 100 });
    const leader = leaderOf(runs.filter(r=>r.external_id===scope), slug, Date.now(), STALE_RUN_MS);
    return leader !== null && leader !== Number(check.id) ? leader : null;
  };
  const duplicate = async (leader: number) => {
    log("duplicate", { headSha, leader });
    await complete(promoted ? blocked : "neutral", "Already being reviewed", `Another ApprovaBot run is reviewing \`${headSha.slice(0, 7)}\` (check run ${leader}); its review is the one that counts.`).catch(() => {});
    return { status: "duplicate" as const };
  };
  try {
    let first = await yieldTo();
    while(req.replyTo && first!==null){
      if(Date.now()+45000>=req.deadlineMs) throw new Error("Review queue deadline reached. Retry the reply.");
      await new Promise(resolve=>setTimeout(resolve,3000));
      first=await yieldTo();
    }
    if (first !== null) return duplicate(first);
    if(req.advisoryOrder){
      const advisory=await advisoryReview(octokit,{owner,repo,pull_number:pull},{
        order:req.advisoryOrder,login:slug,replyTo:req.replyTo,expectedHead:headSha,expectedBase:pr.base.sha,
        beforeWrite:async()=>{if(await yieldTo()!==null)throw new Error("Another delivery owns this review");}
      });
      await complete("neutral","Advisory review",advisory.status);
      return advisory;
    }
    const closed:{path:string;title:string}[]=[];
    const open = await openBotThreads(octokit, owner, repo, pull, slug,closed);
    if (!req.resume && req.replyTo && !open.some(t=>t.commentId===req.replyTo && t.needsReply)) {
      await complete("neutral","Unrelated reply","No open ApprovaBot thread matched.");
      return {status:"skipped" as const};
    }
    // Only the elected reviewer owns the required check. Neutral queue
    // outcomes must never replace a blocking verdict on the same commit.
    await octokit.rest.checks.update({owner,repo,check_run_id:Number(check.id),name:CHECK_NAME,status:"in_progress"});
    promoted = true;
    const stack=await readStack(octokit,owner,repo,pull);
    const config=stackConfig(owner,repo);
    if(stack && (stack.layers[stack.index]!.headRefOid!==headSha || stack.layers[stack.index]!.baseRefOid!==pr.base.sha || stack.layers[stack.index]!.baseRefName!==pr.base.ref))
      throw new Error("Stack moved before review");
    const stackContext = stack && config.review==="context" ? {
      trunk:stack.trunk,current:pull,
      dependencies:stack.layers.slice(0,stack.index).map(l=>({pull:l.number,title:l.title,head:l.headRefOid}))
    }:undefined;
    const conversation=createHash("sha256").update(JSON.stringify(["verification-v3",open,stackKey(stack),config,stackContext,pr.title,pr.body])).digest("hex");
    const refreshed=req.resume && conversation!==req.resume.conversation;
    if(refreshed) log("Restarting the review with current stack and discussion");
    let native=req.resume?.native ?? false;
    let files: FileChange[];
    if(req.resume) files=req.resume.files;
    else {
      try {
        if(pr.changed_files>3000)throw new Error("Git manifest required");
        const listed=await octokit.paginate(octokit.rest.pulls.listFiles,{owner,repo,pull_number:pull,per_page:100});
        if(process.env.VERCEL && req.order && listed.some(f=>!f.patch)) throw new Error("Git manifest required");
        files=await prepareFiles(octokit,{owner,repo},pr,listed);
      } catch(error) {
        if (!process.env.VERCEL || !req.order) throw error;
        log("fetching pinned Git comparison");
        files=await nativeComparison(octokit,req,pr.base.sha,headSha);
        native=true;
      }
    }

    const bodyBlock = await dismissStaleApprovals(octokit, owner, repo, pull, slug, log);
    let result: ReviewResult;
    let provider = "Claude Code";
    const resolutions = new Map<string,string>();
    const answers = new Map<number,string>();
    const promotedThreads=new Set<string>();
    let saveMemory:(()=>Promise<void>)|undefined;
    if (req.order) {
      const reviewThreads=open.map(t=>({...t}));
      const policy=await buildContext(octokit,owner,repo,pull,headSha,pr.base.sha,files,reviewThreads,req.installationId,pr.title+"\n"+(pr.body??""),closed,stackContext?.dependencies);
      const checkpoint=durable()?{
        results:refreshed ? [] : req.resume?.results ?? [],
        limit: req.resume ? 6 : 0,
        retry: refreshed ? 0 : req.resume?.retry ?? 0,
        save:(results:unknown[],retry=0)=>enqueue({owner,repo,pull,installationId:req.installationId,scope,retry,
          trigger:req.trigger,replyTo:req.replyTo,checkId:Number(check.id),order:req.order!,native,files,results,conversation})
      }:undefined;
      const assessment = await assess(octokit, {owner,repo,pull_number:pull},native?{...pr,...nativeTotals(files)}:pr,
        files, reviewThreads,req.order,undefined,req.deadlineMs-30000,async (done:number,total:number)=>{
          await octokit.rest.checks.update({owner,repo,check_run_id:Number(check.id),status:"in_progress",started_at:new Date().toISOString(),
            output:{title:`Reviewing · ${done} of ${total} batches complete`,summary:"Waiting for every batch before posting a review."}})
            .catch(()=>log("could not report batch progress"));
        },checkpoint,stackContext,policy);
      if(!assessment)return {status:"queued" as const};
      provider = assessment.provider;
      const checked=assessment.result as typeof assessment.result & {history:any[]; verified:number};
      saveMemory=()=>policy.remember(checked.history);
      const fixed = new Set<string>();
      const withdrawn = new Set<string>();
      for (const d of assessment.result.decisions) {
        if ("promote" in d && d.promote) {
          const prior=open.find(t=>t.id===d.thread.id);
          if(prior)promotedThreads.add(prior.id);
          answers.set(d.thread.commentId,d.message);
        } else if ("withdraw" in d && d.withdraw) {
          withdrawn.add(d.thread.id);
          resolutions.set(d.thread.id,d.message);
        } else if (d.resolve) {
          fixed.add(d.thread.id);
          resolutions.set(d.thread.id, d.message + "\n\nVerified at \`" + headSha.slice(0,7) + "\` in \`" + d.location + "\`.");
        }
        else if (d.thread.needsReply) answers.set(d.thread.commentId,d.message);
      }
      result = {
        summary:assessment.result.summary+" Independently checked "+checked.verified+" claims. "+fixed.size+" fixes verified, "+withdrawn.size+" withdrawn, reclassified or deferred.",
        findings:assessment.result.comments.map((c:{path:string;line:number;side:string;body:string;severity?:Finding["severity"]})=>({
          severity:c.severity??"important",side:c.side === "LEFT" ? "LEFT" : "RIGHT",path:c.path,line:c.line,title:findingTitle(c.body.slice(c.body.indexOf("\n")+1)),
          body:c.body.slice(c.body.indexOf("\n")+1),
        })),
        still_open:open.flatMap((t,i)=>fixed.has(t.id)||withdrawn.has(t.id)?[]:[i+1]),
        withdrawn:open.flatMap((t,i)=>withdrawn.has(t.id)?[i+1]:[])
      };
    } else {
      const [{data:compare},readToken,claudeToken] = await Promise.all([
        octokit.rest.repos.compareCommitsWithBasehead({owner,repo,basehead:`${pr.base.sha}...${headSha}`,per_page:1}),
        req.app.octokit.rest.apps.createInstallationAccessToken({installation_id:req.installationId,repositories:[repo],permissions:{contents:"read"}}).then(r=>r.data.token),
        claudeAccessToken()
      ]);
      result = await reviewInSandbox({repoUrl:`https://github.com/${owner}/${repo}.git`,readToken,headSha,baseSha:compare.merge_base_commit.sha,claudeToken,deadlineMs:req.deadlineMs,openComments:open.map(describeThread)});
    }

    const stats: Stats = {
      headSha, files: files.length,
      additions: files.reduce((n, f) => n + f.additions, 0), deletions: files.reduce((n, f) => n + f.deletions, 0),
    };
    // Earlier comments are either still a problem (and keep blocking if important) or fixed
    // (and the bot resolves them, visibly). Nothing drops out silently.
    const stillOpen = new Set(result.still_open);
    const withdrawnSet = new Set(result.withdrawn ?? []);
    for (const index of withdrawnSet) if (!open[index-1]?.replies.length && !(req.order && resolutions.has(open[index-1]?.id??"")))
      throw new Error("Cannot withdraw a finding without a maintainer reply");
    const persisting = open.filter((_, i) => stillOpen.has(i + 1)).map(t=>promotedThreads.has(t.id)?{...t,important:true}:t);
    const withdrawn = open.filter((_, i) => withdrawnSet.has(i + 1));
    const fixed = open.filter((_, i) => !stillOpen.has(i + 1) && !withdrawnSet.has(i + 1));
    const findings = sortFindings(result.findings);
    const event = verdict(findings, persisting);
    const blocking = findings.filter((f) => f.severity === "important").length + persisting.filter((c) => c.important).length;

    const anchors = new Map(files.map((f) => [f.filename, parsePatch(f.patch)]));
    // Optional feedback must not create a required conversation.
    const inline = findings.filter((f) => f.severity === "important" && anchors.get(f.path)?.[f.side === "LEFT" ? "left" : "right"].has(f.line));
    const inBody = findings.filter((f) => !inline.includes(f));

    const { data: latest } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
    if ((req.order && (latest.title!==pr.title||latest.body!==pr.body)) || latest.head.sha !== headSha || latest.base.sha !== pr.base.sha || latest.base.ref !== pr.base.ref || latest.state !== "open" || latest.draft) {
      await complete("neutral", "Superseded by a newer push", result.summary);
      return { status: "superseded" as const };
    }
    // Checked again in case the first listing missed a run created at the same moment.
    const later = await yieldTo();
    if (later !== null) return duplicate(later);

    const base = { owner, repo, pull_number: pull, commit_id: headSha, event };
    const liveStack=await readStack(octokit,owner,repo,pull);
    if(stackKey(liveStack)!==stackKey(stack) ||
      (req.order && JSON.stringify(open) !== JSON.stringify(await openBotThreads(octokit,owner,repo,pull,slug)))) {
      if(req.order && durable()){
        await enqueue({owner,repo,pull,installationId:req.installationId,scope,trigger:req.trigger,
          replyTo:req.replyTo,checkId:Number(check.id),order:req.order,native,files,results:[],
          conversation:"refresh-"+conversation+"-"+Date.now()});
        return {status:"queued" as const};
      }
      throw new Error("Stack or conversation changed during review");
    }
    const parent = liveStack || latest.base.ref === latest.base.repo.default_branch ? undefined :
      await stackParent(octokit,owner,repo,pull,latest.base.ref);
    const synthetic=/^gh\/[^/]+\/\d+\/base$/.test(latest.base.ref);
    const waiting = liveStack ? !eligibleLayer(liveStack,config.merge) ||
      (req.autoMerge && event==="APPROVE" && !(await lowerApprovals(octokit,owner,repo,slug,liveStack))) :
      parent !== undefined || req.trigger==="stack parent closed" || synthetic;
    const stackNote=liveStack? stackLabel(liveStack)+(waiting?" · Auto-merge held.":"") :
      parent ? "Stacked PR · Reviewed against #"+parent+". Auto-merge waits for the parent to land and this layer to be retargeted." :
      waiting ? "Stacked PR · Waiting for the stack manager to update the base." : "";
    const persistingImportant = persisting.filter((c) => c.important);
    if (event === "APPROVE" && bodyBlock)
      throw new Error("A prior blocking review has findings outside inline threads. A maintainer must verify the fixes and dismiss review " + bodyBlock.id + " before approval.");
    const binary=files.filter(f=>f.binary).length;
    const bodyFor = (outside: Finding[]) => (req.order || findings.length || persistingImportant.length
      ? reviewBody(result, findings, outside, stats, persistingImportant)
      : cleanBody(stats)).replace("Review by Claude Code.",`Review by ${provider}.`) + (binary ? `\n\n${binary} binary changes reviewed by path, mode, size and Git object identity. Binary contents were not interpreted.` : "");
    const markedBody = (outside: Finding[]) => bodyFor(outside) +
      (stackNote ? "\n\n"+stackNote : "") +
      (outside.some(f => f.severity === "important") ? "\n\n" + BODY_BLOCK : "");
    const body = markedBody(inBody) + (event === "APPROVE" ? "\n\n" + baseStamp(pr.base) : "");
    const comments = inline.map((f) => ({ path: f.path, line: f.line, side: f.side ?? "RIGHT" as const, body: commentBody(f) }));
    const is422 = (err: unknown) => (err as { status?: number }).status === 422;
    const target = { owner, repo, nodeId: latest.node_id, baseRef: liveStack?.trunk ?? latest.base.ref, headSha };
    // Approving: let GitHub merge once the branch's rules pass (turned on before the approval,
    // while the PR can't merge yet). Requesting changes: take back auto-merge ApprovaBot turned on.
    // enableAutoMerge also checks for a ruleset requiring dismissal of stale
    // approvals. A head match alone cannot protect the queued merge.
    const armed = req.autoMerge === true && !waiting && event === "APPROVE" && !latest.auto_merge &&
      await enableAutoMerge(octokit, target, log);
    if (req.autoMerge && (waiting || event === "REQUEST_CHANGES") && latest.auto_merge?.enabled_by?.login === `${slug}[bot]`) {
      await disableAutoMerge(octokit, latest.node_id, log);
    }
    try {
      await octokit.rest.pulls.createReview({ ...base, body, comments }).catch(async (err: unknown) => {
        // GitHub rejects the whole review if it can't place one comment, so retry with every finding
        // in the body. The verdict stands: only nits and pre-existing bugs can be in an approval.
        if (!is422(err) || !comments.length) throw err;
        await octokit.rest.pulls.createReview({ ...base, body: markedBody(findings) + (event === "APPROVE" ? "\n\n" + baseStamp(pr.base) : "") });
      });
    } catch (err) {
      if (armed) await disableAutoMerge(octokit, latest.node_id, log);
      if (!is422(err)) throw err;
      throw new Error(`GitHub rejected the ${event} review: ${(err as Error).message}`);
    }
    submitted = { event, findings: findings.length };
    // A push can land between the check above and the review: then this approval is of an
    // older commit, so withdraw it (the newer push gets its own review).
    if (event === "APPROVE") await dismissStaleApprovals(octokit, owner, repo, pull, slug, log);
    for (const [comment_id,answer] of answers) await octokit.rest.pulls.createReplyForReviewComment({owner,repo,pull_number:pull,comment_id,body:answer});
    const unchanged = async (thread: OpenThread) => {
      const live = (await openBotThreads(octokit,owner,repo,pull,slug)).find(t=>t.id===thread.id);
      const {data:current} = await octokit.rest.pulls.get({owner,repo,pull_number:pull});
      return current.state==="open" && current.head.sha===headSha && current.base.sha===pr.base.sha &&
        !!live && JSON.stringify({...live, needsReply:false})===JSON.stringify({...thread, needsReply:false});
    };
    await resolveFixed(octokit, owner, repo, pull, unchanged, fixed, t => resolutions.get(t.id) ?? `Looks fixed at \`${headSha.slice(0, 7)}\`, so ApprovaBot resolved this. Reopen it if not.`, log);
    await resolveFixed(octokit, owner, repo, pull, unchanged, withdrawn, t => resolutions.get(t.id) ?? `ApprovaBot rechecked this at \`${headSha.slice(0, 7)}\` and accepts the reply above, so it withdrew this comment. Reopen it if that was wrong.`, log);

    await saveMemory?.();
    const bugs = findings.filter(f => f.severity === "bug").length;
    const title = event === "APPROVE"
      ? bugs ? `Approved with ${bugs} nonblocking bug${bugs === 1 ? "" : "s"}` : findings.length ? `Approved with ${findings.length} minor note${findings.length === 1 ? "" : "s"}` : "Approved: no issues found"
      : `Changes requested: ${blocking} important issue${blocking === 1 ? "" : "s"}`;
    if (event === "APPROVE") await complete("success", title, result.summary || title);
    else await complete(blocked, title, result.summary || title);
    log("reviewed", { event, autoMerge: armed, findings: findings.length, blocking, inline: inline.length, open: open.length, resolved: fixed.length, withdrawn: withdrawn.length, costUsd: result.costUsd, report: result.report?.slice(0, 3000) });
    return { status: "reviewed" as const, findings: findings.length };
  } catch (err) {
    const reason = req.order && (err as {request?: unknown}).request ? "GitHub request failed" : String((err as Error)?.message ?? err).slice(0, 1000);
    log("review error", { error: reason, submitted: submitted?.event });
    if (submitted) {
      const what = submitted.event === "APPROVE" ? "Approved" : "Changes requested";
      await complete(blocked, `${what}, but cleanup failed`, `${reason}\n\nThe review was submitted, but a step after it failed. Comment \`@approvabot review\` to run it again.`).catch(() => {});
      return { status: "reviewed" as const, findings: submitted.findings };
    }
    await complete("failure", "Review did not complete", reason.startsWith("Incomplete diff") ? reason : `${reason}\n\nNo review was submitted, so nothing was approved. Comment \`@approvabot review\` to try again.`).catch(() => {});
    return { status: "errored" as const, reason };
  }
}

const THREADS = `query($owner:String!,$repo:String!,$pr:Int!,$after:String){repository(owner:$owner,name:$repo){pullRequest(number:$pr){
  reviewThreads(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{id isResolved path line originalLine comments(first:100){pageInfo{hasNextPage} nodes{originalCommit{oid} databaseId author{login __typename} authorAssociation body}}}}}}}`;

export interface OpenThread {
  followUp?:boolean; needsReply?: boolean; commit?:string; id: string; commentId: number; path: string; line: number | string; title: string; important: boolean;
  /** The bot's comment as posted. */
  comment: string;
  /** Replies from people who can write to the repository; others are ignored, so outsiders can't argue a finding away. */
  replies: Array<{ author: string; body: string }>;
}

const MAINTAINERS = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max)}…` : text);

/** One earlier comment and its maintainer replies, as the model is shown it. */
export function describeThread(t: OpenThread): string {
  const lines = [`${t.path}:${t.line} ${t.title}`, `   Comment: ${clip(t.comment, 1500).replace(/\s*\n\s*/g, " ")}`];
  for (const r of t.replies) lines.push(`   Reply from @${r.author}: ${clip(r.body, 2000).replace(/\s*\n\s*/g, " ")}`);
  return lines.join("\n");
}

/** Only a response from this App can answer a maintainer. */
export function pendingReply(comments: Array<{author:{login:string; __typename?:string}|null; authorAssociation?:string}>, slug:string) {
  for (const c of comments.slice(1).reverse()) {
    if (!c.author) continue;
    if (c.author.login === slug && c.author.__typename === "Bot") return false;
    if (c.author.__typename !== "Bot" && MAINTAINERS.has(c.authorAssociation ?? "")) return true;
  }
  return false;
}

/** The bot's own unresolved review threads. */
async function openBotThreads(octokit: Octokit, owner: string, repo: string, pr: number, slug: string, closed?:{path:string;title:string}[]): Promise<OpenThread[]> {
  type Thread = { id: string; isResolved: boolean; path: string; line: number | null; originalLine: number | null; comments: { pageInfo?:{hasNextPage:boolean};nodes: Array<{ originalCommit?:{oid:string};databaseId: number; author: { login: string; __typename?: string } | null; authorAssociation?: string; body: string }> } };
  type Page = { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: boolean; endCursor: string | null }; nodes: Thread[] } } } };
  const open: OpenThread[] = [];
  let after: string | null = null;
  do {
    const data: Page = await octokit.graphql(THREADS, { owner, repo, pr, after });
    const page = data.repository.pullRequest.reviewThreads;
    for (const t of page.nodes) {
      const first = t.comments.nodes[0];
      const parsedTitle = first && first.author?.login === slug ? titleOf(first.body) : null;
      const title = parsedTitle === "Change requested" ? findingTitle(first!.body.split("\n").slice(1).join("\n")) : parsedTitle;
      if(t.isResolved && title)closed?.push({path:t.path,title});
      if (!t.isResolved && title) {
        if(t.comments.pageInfo?.hasNextPage) throw new Error("Thread too long");
        const replies = t.comments.nodes
          .slice(1)
          .filter((c) => c.author && c.author.__typename !== "Bot" && c.author.login !== slug && MAINTAINERS.has(c.authorAssociation ?? ""))
          .map((c) => ({ author: c.author!.login, body: c.body }));
        const needsReply = pendingReply(t.comments.nodes, slug);
        open.push({ needsReply, commit:first.originalCommit?.oid,id: t.id, commentId: first.databaseId, path: t.path, line: t.line ?? t.originalLine ?? "?", title, important: isImportant(first.body) || t.comments.nodes.slice(1).some(c=>c.author?.login===slug && c.body.startsWith("Reclassified as blocking based on current evidence.")), comment: first.body, replies });
      }
    }
    after = page.pageInfo.hasNextPage ? page.pageInfo.endCursor : null;
  } while (after);
  return open;
}

/** Resolve the bot's own threads that the new review found fixed or withdrew, saying so in the thread. */
async function resolveFixed(octokit: Octokit, owner: string, repo: string, pull: number, unchanged: (t:OpenThread)=>Promise<boolean>, fixed: OpenThread[], message: (t: OpenThread) => string, log: NonNullable<ReviewRequest["log"]>) {
  let missed=0;
  for (const t of fixed) {
    try {
      if (!(await unchanged(t))) continue;
      await octokit.rest.pulls.createReplyForReviewComment({ owner, repo, pull_number: pull, comment_id: t.commentId, body: message(t) });
      if (!(await unchanged(t))) continue;
      await octokit.graphql(`mutation($id:ID!){resolveReviewThread(input:{threadId:$id}){thread{isResolved}}}`, { id: t.id });
    } catch (err) {
      log("could not resolve thread", { thread: t.id, status: (err as { status?: number }).status });
      missed++;
    }
  }
  if(missed)throw Error("Could not deliver "+missed+" thread updates.");
}

/**
 * APPROVE only when this review found nothing important and no earlier important comment is
 * still a problem. Errors never reach here, so they never approve.
 */
export function verdict(findings: Finding[], persisting: Array<{ important: boolean }> = []): "APPROVE" | "REQUEST_CHANGES" {
  return findings.some((f) => f.severity === "important") || persisting.some((c) => c.important) ? "REQUEST_CHANGES" : "APPROVE";
}

/**
 * Withdraw this bot's approvals of earlier commits, so an approval never outlives the code
 * it approved, even where the repository doesn't dismiss stale approvals itself.
 */
async function dismissStaleApprovals(octokit: Octokit, owner: string, repo: string, pull: number, slug: string, log: NonNullable<ReviewRequest["log"]>) {
  // Compare with the PR's head now, not this run's commit: an older run must never dismiss
  // an approval of a newer push.
  const reviews = await octokit.paginate(octokit.rest.pulls.listReviews, { owner, repo, pull_number: pull, per_page: 100 });
  for (const r of reviews) {
    // REST names the bot "<slug>[bot]"; GraphQL uses the bare slug.
    if (r.user?.login !== `${slug}[bot]` || r.state !== "APPROVED") continue;
    const { data: current } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
    if (r.commit_id === current.head.sha && r.body?.trimEnd().endsWith(baseStamp(current.base))) continue;
    await octokit.rest.pulls
      .dismissReview({ owner, repo, pull_number: pull, review_id: Number(r.id), message: "The comparison changed or could not be verified; ApprovaBot is reviewing them again.", event: "DISMISS" })
      .catch(async (err: unknown) => {
        log("rechecking stale approval", { review:r.id,status:(err as {status?:number}).status });
        const {data:live}=await octokit.rest.pulls.getReview({owner,repo,pull_number:pull,review_id:Number(r.id)});
        if(live.state==="APPROVED") throw new Error("Stale approval is still active");
      });
  }
  return reviews.find(r => r.user?.login === `${slug}[bot]` &&
    r.state === "CHANGES_REQUESTED" && r.body?.endsWith(BODY_BLOCK));
}

export type { Finding };
