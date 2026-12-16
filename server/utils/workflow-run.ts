import { getRun } from "workflow/api";
import { getWorld } from "workflow/runtime";
import { parseWorkflowName } from "workflow/observability";

export const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

// The run of this workflow (its short name, e.g. "soakRun") that is pending or running, if any.
export async function findActiveRun(shortName: string) {
  const world = await getWorld();
  // The Vercel World takes one status per query (an array is rejected), so ask for each.
  const lists = await Promise.all(
    (["pending", "running"] as const).map((status) => world.runs.list({ status, resolveData: "none", pagination: {} })),
  );
  return lists.flatMap((list) => list.data).find((run) => parseWorkflowName(run.workflowName)?.shortName === shortName);
}

// GET <route>?runId=<id>&from=<n> -> { status, progress, next, result? }. It never waits: it reads only the chunks that
// already exist (getTailIndex) and returns. `result` is the run's return value once it is completed.
export async function pollRun(url: URL) {
  const runId = url.searchParams.get("runId");
  if (!runId) return json({ error: "runId is required" }, 400);
  const from = Math.max(0, Number(url.searchParams.get("from")) || 0);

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
}
