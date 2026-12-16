import { defineNitroConfig } from "nitro/config";

// The existing http handler (server.js) serves every route; workflow/nitro adds the Workflow runtime routes.
export default defineNitroConfig({
  serverDir: "./server",
  modules: ["workflow/nitro"],
  vercel: { entryFormat: "node" },
  routes: {
    "/**": { handler: "./nitro-handler.mjs", format: "node" },
  },
});
