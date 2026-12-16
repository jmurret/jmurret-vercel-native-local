import { defineEventHandler } from "nitro/h3";
import { getWorld } from "workflow/runtime";
import { hydrateResourceIO, observabilityRevivers, parseStepName } from "workflow/observability";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

// GET /api/soak?runId=<id> -> { status, progress: { logins, exchange }, result? }. (A dynamic route segment is not
// routed by Nitro's Vercel output, so the id is a query parameter.) Progress comes from the outputs of the finished soakLeg steps;
// result ({ data, checks }, as /api/soak used to send) is present once status is "completed".
export default defineEventHandler(async (event) => {
  const runId = event.url.searchParams.get("runId");
  if (!runId) return json({ error: "runId is required" }, 400);
  const world = await getWorld();
  const run = await world.runs.get(runId, { resolveData: "none" }).catch(() => null);
  if (!run) return json({ error: "Unknown run" }, 404);

  const legs: { login: unknown; exchanged: unknown; elapsedMs: number }[] = [];
  let cursor: string | undefined;
  do {
    const page = await world.steps.list({ runId, resolveData: "all", pagination: { cursor } });
    for (const step of page.data) {
      if (parseStepName(step.stepName)?.shortName !== "soakLeg" || step.status !== "completed") continue;
      legs.push(hydrateResourceIO(step, observabilityRevivers).output);
    }
    cursor = page.cursor ?? undefined;
  } while (cursor);
  legs.sort((a, b) => a.elapsedMs - b.elapsedMs);

  const body: Record<string, unknown> = {
    status: run.status,
    progress: { logins: legs.map((leg) => leg.login), exchange: legs.map((leg) => leg.exchanged).find(Boolean) ?? null },
  };
  if (run.status === "completed") {
    const full = await world.runs.get(runId, { resolveData: "all" });
    body.result = hydrateResourceIO(full, observabilityRevivers).output;
  } else if (run.status === "failed") {
    body.error = (run as { error?: unknown }).error ?? "The run failed";
  }
  return json(body);
});
