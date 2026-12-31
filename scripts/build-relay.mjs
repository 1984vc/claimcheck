import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { buildMetadata, goLdflags } from "./build-info.mjs";

mkdirSync("dist", { recursive: true });
const meta = buildMetadata();
// Test-only flag: lets integration tests use mock upstreams on 127.0.0.1.
// Production/release builds are made with build-go.mjs or the Dockerfiles and
// never include this override.
const ldflags = `${goLdflags(meta)} -X claimcheck/internal/relay.allowLoopbackUpstreams=1`;
const result = spawnSync(
  "go",
  ["build", "-mod=vendor", "-trimpath", `-ldflags=${ldflags}`, "-o", "dist/relay", "./cmd/claimcheck"],
  { stdio: "inherit", env: process.env },
);
process.exit(result.status ?? 1);
