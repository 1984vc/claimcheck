import { readFileSync } from "node:fs";

const version = String(process.argv[2] || "").replace(/^v/, "").trim();
if (!version) {
  console.error("Usage: node scripts/release-notes.mjs <version>");
  process.exit(1);
}
const changelog = readFileSync("CHANGELOG.md", "utf8");
const lines = changelog.split(/\r?\n/);
const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const start = lines.findIndex((line) => new RegExp(`^## \\[?${escaped}\\]?`).test(line));
if (start < 0) {
  console.error(`CHANGELOG.md has no section for ${version}; add one before tagging.`);
  process.exit(1);
}
let end = lines.length;
for (let i = start + 1; i < lines.length; i += 1) {
  if (/^##\s+\[?/.test(lines[i])) {
    end = i;
    break;
  }
}
const body = lines.slice(start, end).join("\n").trim();
if (!body) {
  console.error(`CHANGELOG.md section for ${version} is empty.`);
  process.exit(1);
}
process.stdout.write(`${body}\n`);
