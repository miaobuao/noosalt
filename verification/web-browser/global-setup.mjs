import { assertWebBundleBuilt, startStaticServer } from "./static-server.mjs";

export default async function globalSetup() {
  assertWebBundleBuilt();
  const { server, port } = await startStaticServer();
  process.env.PW_BASE_URL = `http://127.0.0.1:${port}`;
  return async () => {
    await new Promise((resolve) => server.close(() => resolve()));
  };
}
