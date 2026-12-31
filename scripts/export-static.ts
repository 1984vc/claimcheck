import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { renderCliScript } from "../agent/cli";
import { agentGuideHtml, agentGuideJson, agentGuideText } from "../agent/guide";

const vault = "https://vault.claimcheck.invalid";
const relay = "https://relay.claimcheck.invalid";
const version = readFileSync("VERSION", "utf8").trim();

mkdirSync("web/dist", { recursive: true });
writeFileSync("web/dist/guide.txt", agentGuideText(vault, relay));
writeFileSync("web/dist/guide.json", JSON.stringify(agentGuideJson(vault, relay), null, 2));
writeFileSync("web/dist/guide.html", agentGuideHtml(vault, relay));
writeFileSync("web/dist/cli.mjs", renderCliScript(vault, relay, version), { mode: 0o755 });
