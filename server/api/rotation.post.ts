import { defineEventHandler } from "nitro/h3";
import { start } from "workflow/api";
import { rotationWatch } from "../../workflows/rotation.mjs";
import { findActiveRun, json } from "../utils/workflow-run";

const DEFAULT_HOURS = 2;
const MAX_HOURS = 48;

// Starts the rotation watcher (K-01 to K-04, K-07) and returns its id; poll GET /api/rotation?runId=<id>.
// ?hours=<n> sets how long it may run (default 2, at most 48). It ends 20 minutes after the old key leaves the JWKS.
// A second run is refused while one is pending or running.
export default defineEventHandler(async (event) => {
  const asked = Number(event.url.searchParams.get("hours"));
  const hours = Number.isFinite(asked) && asked > 0 ? Math.min(asked, MAX_HOURS) : DEFAULT_HOURS;
  const active = await findActiveRun("rotationWatch");
  if (active) return json({ error: "A rotation watch is already in progress", runId: active.runId }, 409);
  const run = await start(rotationWatch, [hours]);
  return json({ runId: run.runId, hours });
});
