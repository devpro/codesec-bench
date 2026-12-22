# Contributing

## The one rule that matters

**Never record a detection without a scan output that shows it.**

Every number comes from a run: `task report` scans the samples, scores the SARIF files against the case manifests, and writes `report/summary.md`.
A table is never written by hand, and the repository keeps the cases, not the output of a run.

This is not a style preference.
The first measured run of this harness contradicted the hand written table it replaced: a rule documented as detecting CWE-396 had never fired, because Semgrep cannot match PHP try/catch structurally.
Hand maintained result tables drift towards what the author expected to happen.

## Adding a case to an existing sample

1. Write the vulnerable code in the sample's `src/`, and a safe counterpart under `src/Safe/`.
   The counterpart must be as similar as possible: same library, same call, same variable names, differing only in the guard.
   A case without a counterpart measures recall alone and will be rejected by `task validate`.
2. Create `cases/<case-id>/case.yaml`, following [docs/case-format.md](docs/case-format.md).
   Include an `anchor` on every expectation, otherwise validation fails.
3. Create `cases/<case-id>/README.md` explaining the defect, why it sits at its difficulty level, and what the counterpart changes.
4. Check the case, then see what the tools find:

```bash
task validate
task scan:sample SAMPLE=<sample>
task score
```

The summary is in `report/summary.md`, which is not committed.

## Adding a sample

1. Create `samples/<stack>/` with a runnable project and a `sample.yaml`.
2. Add cases spread across the difficulty ladder.
   A sample made only of level 1 cases proves nothing, and one made only of level 5 cases produces a table of zeroes.
3. Add the sample to the table in the root `README.md`.

## Adding a tool

Add a branch to `scripts/run_scan.sh`, the name to `TOOLS` in `Taskfile.yml`, and the tool to the `sample.yaml` of each sample it reads.
`npm test` tests the harness.

Requirements:

- It is invoked as a **locally installed binary**.
  A tool published only as an image is an entry of the matrix in [container-scan.yml](.github/workflows/container-scan.yml), pinned by digest, and never runs on a workstation outside its job.
  Add the install command to [docs/tool-notes.md](docs/tool-notes.md).
- It emits SARIF, including a driver version, since that version is what ties a committed result to what produced it.
- It exits through `|| true`, because a scanner that finds nothing and a scanner that crashes both need to be distinguishable from the presence of the output file.

A tool that fits neither is left unwired, and recorded in [docs/backlog.md](docs/backlog.md).

## Difficulty grading

The grade describes the analysis capability required, not how dangerous the bug is.
See [docs/methodology.md](docs/methodology.md).
Grading a level 2 defect as level 4 makes a tool look better than it is when it finds it.

## Writing style

See [AGENTS.md](AGENTS.md).
One sentence per line, no em dashes, no second person.

## Harness language

The harness is Node.js and bash only.
Python appears solely as sample code to be scanned, never as tooling.

## Run the pipeline locally

[IstarCI](https://github.com/devpro/istarci) runs the GitHub Actions pipeline in Docker before the push.
`istarci add` and `istarci install-hook` set it up for this repository.
`.istarci.yml` gives the scan the SonarQube of the machine, and the [container scan](docs/platforms.md#container-scan) a Docker daemon of its own.
