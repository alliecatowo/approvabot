import type { Octokit } from "octokit";
interface Layer {
  number: number;
  state: string;
  draft?: boolean;
  head: { ref: string; repo: { full_name: string } | null };
  base: { ref: string; repo: { full_name: string } };
}
export function childrenOf(parent: Layer, pulls: Layer[]) {
  const repo = parent.base.repo.full_name;
  if (parent.head.repo?.full_name !== repo) return [];
  return pulls
    .filter(
      (p) =>
        p.number !== parent.number &&
        p.state === "open" &&
        !p.draft &&
        p.head.repo?.full_name === repo &&
        p.base.repo.full_name === repo &&
        p.base.ref === parent.head.ref,
    )
    .map((p) => p.number);
}

export async function stackParent(
  client: Octokit,
  owner: string,
  repo: string,
  pull: number,
  ref: string,
) {
  const candidates = await client.paginate(client.rest.pulls.list, {
    owner,
    repo,
    state: "open",
    head: owner + ":" + ref,
    per_page: 100,
  });
  return candidates.find(
    (p) =>
      p.number !== pull &&
      p.head.ref === ref &&
      p.head.repo?.full_name === owner + "/" + repo,
  )?.number;
}

export interface LayerInfo {
  number: number;
  title: string;
  state: string;
  isDraft: boolean;
  baseRefName: string;
  baseRefOid: string;
  headRefName: string;
  headRefOid: string;
  reviewDecision: string | null;
}
export interface Stack {
  number: number;
  trunk: string;
  layers: LayerInfo[];
  index: number;
}
interface StackPage {
  repository: {
    pullRequest: {
      stack: null | {
        number: number;
        size: number;
        baseRefName: string;
        entries: {
          nodes: { position: number; pullRequest: LayerInfo | null }[];
          pageInfo: { hasNextPage: boolean; endCursor: string | null };
        };
      };
    };
  };
}
const QUERY = `query($owner:String!,$repo:String!,$pull:Int!,$after:String){
 repository(owner:$owner,name:$repo){pullRequest(number:$pull){stack{
 number size baseRefName entries(first:100,after:$after){
 pageInfo{hasNextPage endCursor} nodes{position pullRequest{number title state isDraft
 baseRefName baseRefOid headRefName headRefOid reviewDecision}}}}}}}`;

export async function readStack(
  client: Octokit,
  owner: string,
  repo: string,
  pull: number,
): Promise<Stack | null> {
  const layers: LayerInfo[] = [];
  let after: string | null = null,
    identity = "";
  for (;;) {
    const data: StackPage = await client.graphql(QUERY, {
      owner,
      repo,
      pull,
      after,
    });
    const stack = data.repository.pullRequest.stack;
    if (!stack && !after) return null;
    if (!stack) throw new Error("Stack changed during pagination");
    const version = JSON.stringify([
      stack.number,
      stack.size,
      stack.baseRefName,
    ]);
    if (identity && identity !== version)
      throw new Error("Stack changed during pagination");
    identity = version;
    for (const { position, pullRequest } of stack.entries.nodes) {
      if (
        !pullRequest ||
        position !== layers.length + 1 ||
        layers.some((l) => l.number === pullRequest.number)
      )
        throw new Error("Missing or inconsistent stack layer");
      layers.push(pullRequest);
    }
    if (!stack.entries.pageInfo.hasNextPage) {
      const index = layers.findIndex((l) => l.number === pull);
      if (index < 0 || layers.length !== stack.size)
        throw new Error("Incomplete stack");
      return { number: stack.number, trunk: stack.baseRefName, layers, index };
    }
    after = stack.entries.pageInfo.endCursor;
    if (!after) throw new Error("Missing stack cursor");
  }
}

export function stackConfig(owner: string, repo: string) {
  const perRepo = JSON.parse(process.env.APPROVABOT_STACK_OVERRIDES || "{}")[
    owner + "/" + repo
  ];
  const review =
    perRepo?.review ?? process.env.APPROVABOT_STACK_REVIEW ?? "context";
  const merge =
    perRepo?.merge ?? process.env.APPROVABOT_STACK_MERGE ?? "bottom";
  if (
    !["context", "layer"].includes(review) ||
    !["manual", "bottom", "through", "all"].includes(merge)
  )
    throw new Error("Invalid stack configuration");
  return { review, merge };
}

export function stackKey(stack: Stack | null) {
  return stack
    ? JSON.stringify([
        stack.number,
        stack.trunk,
        stack.layers
          .slice(0, stack.index + 1)
          .map((l) => [
            l.number,
            l.state,
            l.isDraft,
            l.baseRefName,
            l.baseRefOid,
            l.headRefName,
            l.headRefOid,
          ]),
      ])
    : "";
}

export function eligibleLayer(stack: Stack, mode: string) {
  const { trunk } = stack;
  const first = stack.layers.findIndex((l) => l.state !== "MERGED");
  if (first < 0 || first > stack.index) return false;
  const layers = stack.layers.slice(first);
  const index = stack.index - first;
  if (
    mode === "manual" ||
    (mode === "bottom" && index !== 0) ||
    (mode === "all" && index !== layers.length - 1)
  )
    return false;
  return layers
    .slice(0, index + 1)
    .every(
      (l, i) =>
        l.state === "OPEN" &&
        !l.isDraft &&
        l.baseRefName === (i === 0 ? trunk : layers[i - 1]!.headRefName) &&
        (i === 0 || l.baseRefOid === layers[i - 1]!.headRefOid) &&
        (i === index || l.reviewDecision === "APPROVED"),
    );
}

export function stackLabel(stack: Stack) {
  return (
    "Stack " +
    stack.number +
    " · layer " +
    (stack.index + 1) +
    " of " +
    stack.layers.length +
    " · " +
    stack.layers.map((l) => "#" + l.number).join(" → ")
  );
}

// Upper layers cannot gain authority to merge a prefix from an unrelated
// approval. Verify this App actually approved each lower comparison.
export async function lowerApprovals(
  client: Octokit,
  owner: string,
  repo: string,
  slug: string,
  stack: Stack,
) {
  for (const layer of stack.layers.slice(0, stack.index)) {
    if (layer.state === "MERGED") continue;
    const reviews = await client.paginate(client.rest.pulls.listReviews, {
      owner,
      repo,
      pull_number: layer.number,
      per_page: 100,
    });
    const latest = reviews
      .filter(
        (r) =>
          r.user?.login === slug + "[bot]" &&
          ["APPROVED", "CHANGES_REQUESTED", "DISMISSED"].includes(r.state),
      )
      .at(-1);
    const stamp = `<!-- approvabot:base:${Buffer.from(layer.baseRefName).toString("base64url")}:${layer.baseRefOid} -->`;
    if (
      latest?.state !== "APPROVED" ||
      latest.commit_id !== layer.headRefOid ||
      !latest.body?.trimEnd().endsWith(stamp)
    )
      return false;
  }
  return true;
}
