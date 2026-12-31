import { readFileSync, writeFileSync } from "node:fs";

const next = (process.argv[2] || "").trim();
if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(next)) {
  console.error("Usage: node scripts/bump-version.mjs <X.Y.Z[-prerelease]>");
  process.exit(1);
}

function updateJson(path, updater) {
  const data = JSON.parse(readFileSync(path, "utf8"));
  updater(data);
  writeFileSync(path, `${JSON.stringify(data, null, 2)}\n`);
}

writeFileSync("VERSION", `${next}\n`);
updateJson("package.json", (pkg) => {
  pkg.version = next;
});
updateJson("package-lock.json", (lock) => {
  lock.version = next;
  if (lock.packages?.[""]) lock.packages[""].version = next;
});
console.log(`Version set to ${next}. Update CHANGELOG.md before tagging.`);
