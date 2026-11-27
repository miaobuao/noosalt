import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(__dirname, "../../crates/sys-apps/dist/sdk");

export default ({ mode }) => {
  const isLoader = mode === "loader";
  return {
    logLevel: "warn",
    plugins: isLoader
      ? []
      : [
          {
            name: "spacekernel-sdk-ui-css",
            closeBundle() {
              fs.copyFileSync(
                path.join(__dirname, "src/ui.css"),
                path.join(outDir, "ui.css"),
              );
            },
          },
        ],
    build: {
      outDir,
      emptyOutDir: !isLoader,
      sourcemap: false,
      minify: true,
      lib: {
        entry: path.join(__dirname, isLoader ? "src/loader.ts" : "src/runtime.ts"),
        name: isLoader ? "SpaceKernelBundleLoader" : "SpaceKernelSdk",
        formats: ["iife"],
        fileName: () => (isLoader ? "loader.js" : "spacekernel.js"),
      },
    },
  };
};
