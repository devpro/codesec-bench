// Tests of the harness itself, run by npm test: a mistake here would be published as the result of a tool.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { REPO_ROOT, extractCwes, loadSarif } from "./bench.mjs";

const run = promisify(execFile);

/** Copies the harness and one sample to a directory of its own, so that a test never writes in the repository. */
function workbench(t, sample) {
  const root = mkdtempSync(join(tmpdir(), "codesec-bench-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const path of ["scripts", "schema", "Taskfile.yml", "package.json", `samples/${sample}`]) {
    cpSync(join(REPO_ROOT, path), join(root, path), { recursive: true });
  }
  symlinkSync(join(REPO_ROOT, "node_modules"), join(root, "node_modules"));
  return root;
}

const sarif = (results) => ({ version: "2.1.0", runs: [{ tool: { driver: { name: "tool", version: "1.0.0" } }, results }] });
const locatedIn = (uri, startLine) => [
  { physicalLocation: { artifactLocation: { uri }, ...(startLine ? { region: { startLine } } : {}) } },
];

async function scorePython(t, results) {
  const root = workbench(t, "python-flask");
  mkdirSync(join(root, "report/python-flask"), { recursive: true });
  writeFileSync(join(root, "report/python-flask/osv-scanner.sarif"), JSON.stringify(sarif(results)));
  await run("node", ["scripts/score.mjs", "--quiet"], { cwd: root });
  return JSON.parse(readFileSync(join(root, "report/scores.json"), "utf8")).samples[0].tools["osv-scanner"].totals;
}

test("a CWE is read in the notation of each tool", () => {
  assert.deepEqual(extractCwes("CWE-89: SQL Injection", "external/cwe/cwe-079", "cwe:798"), ["CWE-89", "CWE-79", "CWE-798"]);
});

test("a finding without a line is kept, with no line", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "codesec-bench-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, "tool.sarif");
  writeFileSync(path, JSON.stringify(sarif([{ ruleId: "CVE-2020-14343", locations: locatedIn("requirements.txt") }])));
  assert.equal(loadSarif(path, "tool").findings[0].line, null);
});

test("a finding without a line detects the dependency its advisory names", async (t) => {
  const totals = await scorePython(t, [{ ruleId: "CVE-2020-14343", locations: locatedIn("requirements.txt") }]);
  assert.equal(totals.detected, 1);
});

test("a finding without a line is never a partial detection of another advisory", async (t) => {
  const totals = await scorePython(t, [{ ruleId: "CVE-2000-0001", locations: locatedIn("requirements.txt") }]);
  assert.deepEqual([totals.detected, totals.partial, totals.unexpected], [0, 0, 1]);
});

test("a tool name the runner does not know fails the validation", async (t) => {
  const root = workbench(t, "python-flask");
  const manifest = join(root, "samples/python-flask/sample.yaml");
  writeFileSync(manifest, readFileSync(manifest, "utf8").replace("  trivy: []", "  trivvy: []"));
  await assert.rejects(run("node", ["scripts/validate_cases.mjs"], { cwd: root }), /unknown tool 'trivvy'/);
});

/** Answers as the API of SonarQube does, with one issue, one hotspot and their rules. */
async function sonarqube(t, { hotspotsStatus = 200, taskStatus = "SUCCESS", cweFacet = true } = {}) {
  const rules = { "python:S2077": ["89"], "python:S4790": ["328", "unknown"] };
  const server = createServer((request, response) => {
    const url = new URL(request.url, "http://localhost");
    const answer = (body, status = 200) => response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (request.headers.authorization !== "Bearer secret") return answer({}, 401);
    switch (url.pathname) {
      case "/api/ce/task": return answer({ task: { status: taskStatus } });
      case "/api/system/status": return answer({ version: "26.12.0" });
      case "/api/issues/search": return answer({ paging: { total: 1 }, issues: [{ rule: "python:S2077", component: "key:src/db.py", line: 25, message: "sql" }] });
      case "/api/hotspots/search":
        if (url.searchParams.get("project") !== "key") return answer({ errors: [{ msg: "a project is required" }] }, 400);
        return answer({ paging: { total: 1 }, hotspots: [{ ruleKey: "python:S4790", component: "key:src/a.py", line: 3, message: "hash" }] }, hotspotsStatus);
      case "/api/rules/show": return answer({ rule: { key: url.searchParams.get("key") } });
      case "/api/rules/search": {
        const values = rules[url.searchParams.get("rule_key")].map((val) => ({ val, count: 1 }));
        return answer({ total: 1, facets: cweFacet && url.searchParams.get("facets") === "cwe" ? [{ property: "cwe", values }] : [] });
      }
      default: return answer({}, 404);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());

  const directory = mkdtempSync(join(tmpdir(), "codesec-bench-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  writeFileSync(join(directory, "report-task.txt"), "ceTaskId=1\n");
  const output = join(directory, "out.sarif");
  const env = { ...process.env, SONAR_HOST_URL: `http://127.0.0.1:${server.address().port}`, SONAR_TOKEN: "secret" };
  const result = await run("node", [join(REPO_ROOT, "scripts/import_sonarqube.mjs"), "key", join(directory, "report-task.txt"), output], { env });
  return { ...result, output };
}

test("the issues and the hotspots of SonarQube become findings with the CWE of their rule", async (t) => {
  const { output } = await sonarqube(t);
  const { findings, version } = loadSarif(output, "sonarqube");
  assert.equal(version, "26.12.0");
  assert.deepEqual(findings.map((f) => [f.ruleId, f.file, f.line, f.cwe]), [
    ["python:S2077", "src/db.py", 25, ["CWE-89"]],
    ["python:S4790", "src/a.py", 3, ["CWE-328"]],
  ]);
});

test("hotspots the token cannot read are said, and never silently left out", async (t) => {
  const { output, stderr } = await sonarqube(t, { hotspotsStatus: 403 });
  assert.equal(loadSarif(output, "sonarqube").findings.length, 1);
  assert.match(stderr, /hotspots are not measured/);
});

test("an analysis SonarQube failed to process is an error", async (t) => {
  await assert.rejects(sonarqube(t, { taskStatus: "FAILED" }), /FAILED/);
});

test("a server that does not give the CWE of a rule is an error, and never a missed finding", async (t) => {
  await assert.rejects(sonarqube(t, { cweFacet: false }), /no CWE facet/);
});
