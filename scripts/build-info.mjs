import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

export function readVersion() {
  const version = readFileSync("VERSION", "utf8").trim();
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`VERSION is not valid semantic versioning: ${JSON.stringify(version)}`);
  }
  return version;
}

export function buildMetadata() {
  const version = readVersion();
  let commit = process.env.GITHUB_SHA || process.env.COMMIT || "";
  let buildDate = process.env.BUILD_DATE || "";
  if (!commit) {
    try {
      commit = execFileSync("git", ["rev-parse", "--short=12", "HEAD"], { encoding: "utf8" }).trim();
    } catch {
      commit = "unknown";
    }
  }
  if (!buildDate) {
    const epoch = process.env.SOURCE_DATE_EPOCH;
    if (epoch && /^\d+$/.test(epoch)) {
      buildDate = new Date(Number(epoch) * 1000).toISOString();
    } else {
      try {
        buildDate = execFileSync("git", ["log", "-1", "--format=%cI"], { encoding: "utf8" }).trim();
      } catch {
        buildDate = new Date().toISOString();
      }
    }
  }
  return { version, commit, buildDate };
}

export function goLdflags(meta = buildMetadata()) {
  return [
    "-s",
    "-w",
    `-X claimcheck/internal/version.Version=${meta.version}`,
    `-X claimcheck/internal/version.Commit=${meta.commit}`,
    `-X claimcheck/internal/version.BuildDate=${meta.buildDate}`,
  ].join(" ");
}
