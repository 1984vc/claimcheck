import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

export function checkVersion(expectedTag = "") {
  const version = readFileSync("VERSION", "utf8").trim();
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`VERSION is not valid SemVer: ${JSON.stringify(version)}`);
  }
  const pkg = readJson("package.json");
  if (pkg.version !== version) {
    throw new Error(`package.json version ${pkg.version} does not match VERSION ${version}`);
  }
  const lock = readJson("package-lock.json");
  const lockVersion = lock.packages?.[""]?.version ?? lock.version;
  if (lockVersion !== version) {
    throw new Error(`package-lock.json root version ${lockVersion} does not match VERSION ${version}`);
  }
  const tagVersion = String(expectedTag || "").replace(/^v/, "");
  if (tagVersion && tagVersion !== version) {
    throw new Error(`tag ${expectedTag} does not match VERSION ${version}`);
  }
  return version;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const version = checkVersion(process.argv[2] || "");
    console.log(`version ${version} is consistent`);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
