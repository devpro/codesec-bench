#!/usr/bin/env node
//
// Write the findings of one SonarQube project as SARIF, so that it is scored as every other tool.
//
// The server keeps its findings and has no SARIF export, so they are read through its API once it has processed the analysis.
// Reads SONAR_HOST_URL and SONAR_TOKEN.
//
// Usage:
//   node scripts/import_sonarqube.mjs <project key> <report-task.txt of the scanner> <output.sarif>

import { readFileSync, writeFileSync } from "node:fs";

const [project, taskFile, output] = process.argv.slice(2);
const { SONAR_HOST_URL: host, SONAR_TOKEN: token } = process.env;

if (!project || !taskFile || !output || !host || !token) {
  console.error("usage: SONAR_HOST_URL=<url> SONAR_TOKEN=<token> import_sonarqube.mjs <project> <report-task.txt> <output.sarif>");
  process.exit(2);
}

const PAGE_SIZE = 500;

async function get(path, parameters = {}) {
  const url = new URL(`${host.replace(/\/$/, "")}${path}`);
  for (const [key, value] of Object.entries(parameters)) url.searchParams.set(key, value);
  const response = await fetch(url, { headers: { authorization: `Bearer ${token}` } });
  if (!response.ok) {
    // The status alone does not say which parameter a version of the server refuses.
    const said = (await response.text()).slice(0, 500);
    throw Object.assign(new Error(`SonarQube answered ${response.status} to ${path}: ${said}`), { status: response.status });
  }
  return response.json();
}

async function getAll(path, field, parameters) {
  const items = [];
  for (let page = 1; ; page += 1) {
    const body = await get(path, { ...parameters, p: page, ps: PAGE_SIZE });
    items.push(...body[field]);
    if (!body[field].length || items.length >= body.paging.total) return items;
  }
}

/** Waits for the server, because it processes an analysis after the scanner has ended, and would answer with the previous one. */
async function processed() {
  const id = readFileSync(taskFile, "utf8").match(/^ceTaskId=(.+)$/m)?.[1];
  if (!id) throw new Error(`No ceTaskId in ${taskFile}`);
  for (;;) {
    const { task } = await get("/api/ce/task", { id });
    if (task.status === "SUCCESS") return;
    if (!["PENDING", "IN_PROGRESS"].includes(task.status)) throw new Error(`The analysis ended as ${task.status}`);
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
}

async function hotspots() {
  try {
    return await getAll("/api/hotspots/search", "hotspots", { project });
  } catch (error) {
    if (error.status !== 403) throw error;
    // An analysis token reads the issues and not the hotspots, and a missing finding must not look like a missed one.
    console.error("    the token cannot read the Security Hotspots, so hotspots are not measured");
    return [];
  }
}

await processed();

const found = [
  ...(await getAll("/api/issues/search", "issues", { components: project, resolved: "false" })),
  ...(await hotspots()).map((hotspot) => ({ ...hotspot, rule: hotspot.ruleKey })),
];

const rules = [];
for (const id of [...new Set(found.map((finding) => finding.rule))].sort()) {
  // Community leaves the standards out of api/rules/show, and gives them as a facet of the search only.
  const { facets } = await get("/api/rules/search", { rule_key: id, facets: "cwe", ps: 1 });
  const facet = facets?.find(({ property }) => property === "cwe");
  if (!facet) throw new Error(`SonarQube gave no CWE facet for ${id}, so its findings cannot be scored`);
  rules.push({ id, properties: { tags: facet.values.filter(({ val }) => /^\d+$/.test(val)).map(({ val }) => `cwe:${val}`) } });
}

const { version } = await get("/api/system/status");

const sarif = {
  $schema: "https://json.schemastore.org/sarif-2.1.0.json",
  version: "2.1.0",
  runs: [
    {
      tool: { driver: { name: "SonarQube", semanticVersion: version, rules } },
      results: found.map((finding) => ({
        ruleId: finding.rule,
        message: { text: finding.message ?? "" },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: finding.component.slice(project.length + 1) },
              ...(finding.line ? { region: { startLine: finding.line } } : {}),
            },
          },
        ],
      })),
    },
  ],
};

writeFileSync(output, `${JSON.stringify(sarif, null, 2)}\n`, "utf8");
