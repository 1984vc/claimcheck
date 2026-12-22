import { mkdirSync, writeFileSync } from "node:fs";
import { renderCliScript } from "../src/cli";
import { agentGuideHtml, agentGuideJson, agentGuideText } from "../src/guide";

const vault = "https://vault.claimcheck.invalid";
const relay = "https://relay.claimcheck.invalid";

mkdirSync("web/dist", { recursive: true });
writeFileSync("web/dist/guide.txt", agentGuideText(vault, relay));
writeFileSync("web/dist/guide.json", JSON.stringify(agentGuideJson(vault, relay), null, 2));
writeFileSync("web/dist/guide.html", agentGuideHtml(vault, relay));
writeFileSync("web/dist/cli.mjs", renderCliScript(vault, relay));
