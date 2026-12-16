import { defineEventHandler } from "nitro/h3";
import { pollRun } from "../utils/workflow-run";

// GET /api/rotation?runId=<id>&from=<n> -> { status, progress, next, result? }, like GET /api/soak.
//   progress: one record per leg of the rotation watcher (the kids in the JWKS, the kid Vercel signs with, what each
//   surface answered, the events seen so far).
//   result: { data, checks } for K-01 to K-04 and K-07 once status is "completed".
export default defineEventHandler((event) => pollRun(event.url));
