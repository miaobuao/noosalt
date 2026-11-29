import { defineSpaceAppConfig } from "@spacekernel/sdk/vite";

export default defineSpaceAppConfig({
  workerEntries: {
    "directory-worker": "src/directoryWorker.ts",
  },
});
