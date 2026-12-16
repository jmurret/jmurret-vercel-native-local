import { defineEventHandler } from "nitro/h3";
import { start } from "workflow/api";
import { getWorld } from "workflow/runtime";
import { parseWorkflowName } from "workflow/observability";
import { soakRun } from "../../workflows/soak.mjs";

const MAX_MINUTES = 30;
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

// Starts a soak run (DB-05, TX-03, N-07) and returns its id; poll GET /api/soak?runId=<id>.
// ?minutes=<1..30> shortens the run (default 30). A second run is refused while one is pending or running.
export default defineEventHandler(async (event) => {
  const asked = Number(event.url.searchParams.get("minutes"));
  const minutes = Number.isFinite(asked) && asked >= 1 ? Math.min(asked, MAX_MINUTES) : MAX_MINUTES;
  const world = await getWorld();
  // The Vercel World takes one status per query (an array is rejected), so ask for each.
  const lists = await Promise.all(
    (["pending", "running"] as const).map((status) => world.runs.list({ status, resolveData: "none", pagination: {} })),
  );
  const active = lists.flatMap((list) => list.data).find((run) => parseWorkflowName(run.workflowName)?.shortName === "soakRun");
  if (active) return json({ error: "A soak run is already in progress", runId: active.runId }, 409);
  const run = await start(soakRun, [minutes]);
  return json({ runId: run.runId, minutes });
});
