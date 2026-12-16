import { defineEventHandler } from "nitro/h3";
import { pollRun } from "../utils/workflow-run";

// GET /api/soak?runId=<id>&from=<n> -> { status, progress, next, result? }. (A dynamic route segment is not routed by
// Nitro's Vercel output, so the id is a query parameter.)
//   progress: the { login, exchange } records the soak legs wrote to the run's stream from index `from` on.
//   next: pass it as `from` on the next poll.
//   result: { data, checks }, as /api/soak used to send, once status is "completed".
export default defineEventHandler((event) => pollRun(event.url));
