import { defineEventHandler } from "nitro/h3";
import { start } from "workflow/api";
import { soakRun } from "../../workflows/soak.mjs";
import { findActiveRun, json } from "../utils/workflow-run";

const MAX_MINUTES = 30;

// Starts a soak run (DB-05, TX-03, N-07) and returns its id; poll GET /api/soak?runId=<id>.
// ?minutes=<1..30> shortens the run (default 30). A second run is refused while one is pending or running.
export default defineEventHandler(async (event) => {
  const asked = Number(event.url.searchParams.get("minutes"));
  const minutes = Number.isFinite(asked) && asked >= 1 ? Math.min(asked, MAX_MINUTES) : MAX_MINUTES;
  const active = await findActiveRun("soakRun");
  if (active) return json({ error: "A soak run is already in progress", runId: active.runId }, 409);
  const run = await start(soakRun, [minutes]);
  return json({ runId: run.runId, minutes });
});
