import { defineEventHandler } from "nitro/h3";
import { getRun } from "workflow/api";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

// GET /api/soak?runId=<id>&from=<n> -> { status, progress, next, result? }. (A dynamic route segment is not routed by
// Nitro's Vercel output, so the id is a query parameter.)
//   progress: the { login, exchange } records the soak legs wrote to the run's stream from index `from` on.
//   next: pass it as `from` on the next poll.
//   result: { data, checks }, as /api/soak used to send, once status is "completed".
// It never waits: it reads only the chunks that already exist (getTailIndex) and returns.
export default defineEventHandler(async (event) => {
  const runId = event.url.searchParams.get("runId");
  if (!runId) return json({ error: "runId is required" }, 400);
  const from = Math.max(0, Number(event.url.searchParams.get("from")) || 0);

  const run = getRun(runId);
  let status: string;
  try {
    status = await run.status;
  } catch {
    return json({ error: "Unknown run" }, 404);
  }

  const readable = run.getReadable({ startIndex: from });
  const tail = await readable.getTailIndex();
  const progress: unknown[] = [];
  if (tail >= from) {
    const reader = readable.getReader();
    for (let i = from; i <= tail; i++) {
      const { value, done } = await reader.read();
      if (done) break;
      progress.push(value);
    }
    await reader.cancel().catch(() => {});
  } else {
    await readable.cancel().catch(() => {});
  }

  const body: Record<string, unknown> = { status, progress, next: from + progress.length };
  if (status === "completed") body.result = await run.returnValue;
  else if (status === "failed") body.error = "The run failed; see the run in the Workflow dashboard";
  return json(body);
});
