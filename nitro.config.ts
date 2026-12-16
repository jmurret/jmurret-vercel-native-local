import { defineNitroConfig } from "nitro/config";

// The existing http handler (server.js) serves every route; workflow/nitro adds the Workflow runtime routes.
export default defineNitroConfig({
  modules: ["workflow/nitro"],
  vercel: { entryFormat: "node" },
  routes: {
    "/**": { handler: "./server.js", format: "node" },
  },
});
