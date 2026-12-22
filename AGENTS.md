# codesec-bench: agent context

A workbench for measuring what code security tools actually catch.

Target platform is Linux, including WSL2, and `bash`.

## Working rules

- **Every command runs in the foreground, and the agent waits for it.**
  No background command, no subagent, no fork, no parallel task, even for a long command, research or a read-only investigation.
- **The machine is left as it was found, apart from the intended changes.**
  What a check creates, a container, a process, a worktree, a scratch file, is removed whether it passes or fails.
- Linters are never run by an agent, and never imitated by hand: no `markdownlint`, no `yamllint`, no rewrapping a paragraph so a tool is quieter.
  The pipeline runs them, and the owner decides about every finding.
  Test commands are not linters.
- `neatmd` is a formatter, not a linter.
  If installed, as the npm package or in `~/repos/neatmd` (`node ~/repos/neatmd/bin/cli.js`), it runs with `--check` on every changed Markdown file,
  and each change it proposes is read: a right one is kept, a wrong one is reported as a neatmd issue instead of applied.
- Preserve existing comments and formatting when editing a file.
- If installed, the IstarCI daemon runs the pipeline on every commit by itself, so an agent never starts a run.
  `istarci wait` waits for the run of `HEAD` and prints the log of each job that failed, and the `pre-push` hook gates a push on it.
- Test before code when applicable: a regression test is seen failing for the stated reason before the fix.
- Commit only when asked, and **never push**.
  A commit goes on the current branch, and a feature branch is created only when a commit is asked for and the checkout is on `main`.
  A commit never names the agent (Claude, for example), so it has no `Co-Authored-By` line for it.
  Its first line is short and sums up the change, then an empty line, then the details.
- Shell scripts are `snake_case` and committed with the executable bit (`git update-index --chmod=+x`).
- Headers stay: short documentation still has sections.
- Documentation is as short as possible.

## Hard rules

- **A third-party container image is never run on this workstation.**
  No `docker run` and no `docker pull` of an image not published by Docker or by GitHub, scanners, linters and helper images included.
  A tool is installed as a local binary, and a tool with no local install path is left unwired and reported, never run from an image as a workaround.
  It covers `semgrep/semgrep`, `bearer/bearer` and `pipelinecomponents/yamllint`, and a tool left unwired is recorded in `docs/backlog.md`.
  The images the repository already names, in `.istarci.yml`, a compose file or a task, were chosen by the owner and are the only exception.
  A tool published only as an image runs in `.github/workflows/container-scan.yml`, pinned by digest and started by hand, in the Docker daemon `runner.isolatedDocker` deletes with the job.
  An agent never runs such an image itself, nor gives that job a credential.
- **Only GitHub Actions published by `github` or `docker` are used in workflows.**
  The reusable workflows and actions of `devpro/github-workflow-parts` are also allowed.
- **A tool is downloaded from its official release, and its SHA256 checksum is verified.**
  This holds for a workflow, a pipeline, a script and a Dockerfile, for every tool that no package manager of the runner or the image provides.
  An action outside the catalog becomes such an explicit download.
- **The harness is Node.js and bash only.**
  Python appears only as sample code to be scanned, never as tooling.
- **Planted credentials are never weakened to get a push through.**
  Samples contain deliberately realistic secrets, and GitHub push protection blocks vendor shaped ones.
  The resolution is to allow the secret through the unblock URL as used in tests, not to mutate the literal, which would delete the finding the case exists to measure.
  Record which detector caught it: that is a free measurement from a tool the bench cannot otherwise run.
- **A detection is never recorded without a scan output that shows it.**
  Every number comes from a run of `task report`, which writes `report/summary.md` from the SARIF files of the scan.
  A result table is never written by hand.
  The first measured run of the harness contradicted the hand written table it replaced: a rule documented as detecting CWE-396 had never fired.

## Writing style

Applies to Markdown, code comments, commit messages, command output, input descriptions, error messages and prose in scripts.

- **Natural, simple English, in the style of ASD-STE100.**
  Short sentences in the active voice, with common words.
- **A comment says why, not what, and the why is timeless.**
  The code says what it does.
  A comment records only what cannot be read off it: the failure it prevents, the constraint that made the obvious shape wrong, the alternative rejected and why.
  Never "used to", never "this replaced": a comment is not a conversation log.
- **A code comment starts with a verb and lower case, without a full stop when it is a single sentence.**
  "sets X for Y", "uses X, because Y", "does X, so that Y".
  Not "Read by X as Y, the Z being W".
- **One thought per line.**
  Every sentence starts on its own line, and a long one breaks at a clause boundary (after a comma, before "and" or "so"), never mid-clause.
  Lines follow `.editorconfig`: at most 180 characters, and 240 in Markdown.
- **No em dash, no en dash, nor a spaced hyphen standing in for one.**
  A colon, a comma, or a full stop.
- **No second person.**
  "The working tree", not "your working tree"; `<token>`, not `<your-token>`.
- Conventions are the repository's: a report states what the repository does, not what the reader asked for.
- `ini` is the fence language for `.properties` blocks, and `>` marks UI navigation, for example **Settings > General**.

## Repository conventions

The root `README.md` stays as short as possible.
Shared content lives in `docs/` and is linked, never copied.
Contributor-facing material lives in `CONTRIBUTING.md` at the repository root.
Each sample README is self-sufficient for that sample and links out for anything generic.

Target platform is Linux, including WSL2, and `bash`.

## Push gate

`git push` is gated by [IstarCI](../istarci), a local daemon installed through `.git/hooks/pre-push`.
It runs the pipelines of `.github/workflows` and `.gitlab-ci.yml` on each commit, and a set of security checks described in `../istarci/docs/security-checks.md`.
Its secret check runs gitleaks on the commits not yet on any remote.
gitleaks reads only the lines a commit adds, so a commit that deletes a copy of a planted secret passes the gate, while GitGuardian, which reads removed lines too, raises an incident on it.
