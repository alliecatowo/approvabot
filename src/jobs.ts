import { randomUUID } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import { put, get, del } from "@vercel/blob";
import { send } from "@vercel/queue";

export interface FileChange {
  filename: string;
  additions: number;
  deletions: number;
  patch?: string;
  binary?: { beforeBytes: number; afterBytes: number };
}

export interface Snapshot {
  installationId: number;
  owner: string;
  repo: string;
  pull: number;
  checkId: number;
  scope: string;
  order: string;
  conversation: string;
  replyTo?: number;
  trigger: string;
  files: FileChange[];
  native: boolean;
  results: unknown[];
  retry?: number;
}

export const topic = "approvabot-reviews";
export const durable = () =>
  Boolean(
    process.env.BLOB_READ_WRITE_TOKEN &&
    process.env.VERCEL_ENV === "production",
  );

const path = (id: string) => {
  if (!/^[a-f0-9-]{36}$/.test(id)) throw new Error("Invalid review id");
  return "reviews/" + id + ".json.gz";
};

// No installation tokens or provider credentials in checkpoints or messages.
export async function enqueue(state: Snapshot) {
  const id = randomUUID();
  await put(path(id), gzipSync(JSON.stringify(state)), {
    access: "private",
    addRandomSuffix: false,
    contentType: "application/gzip",
  });
  try {
    await send(
      topic,
      { id },
      {
        delaySeconds: state.retry ? 45 * state.retry : 0,
        idempotencyKey:
          state.checkId +
          "-" +
          state.results.length +
          "-" +
          state.conversation +
          "-" +
          (state.retry ?? 0),
      },
    );
  } catch (err) {
    await remove(id);
    throw err;
  }
}

export async function load(id: string): Promise<Snapshot | null> {
  const blob = await get(path(id), { access: "private", useCache: false });
  if (!blob) return null;
  if (blob.statusCode !== 200) throw new Error("Cannot load review");
  const bytes = await new Response(blob.stream).arrayBuffer();
  return JSON.parse(gunzipSync(Buffer.from(bytes)).toString("utf8"));
}

export const remove = (id: string) => del(path(id));
