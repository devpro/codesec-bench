# Platforms

The bench runs tools locally and on real platforms.

Local runs produce the SARIF that every number of a summary is generated from.
Platform runs exercise features that cannot be reproduced locally at all: push protection, Ultimate tier taint analysis, and the difference between a product's default configuration and its full capability.

## GitHub

Repository: `github.com/devpro/codesec-bench`.

### Push protection blocked the first push, and that is a result

Pushing the Python sample was rejected:

```text
remote: - GITHUB PUSH PROTECTION
remote:     - Push cannot contain secrets
remote:       —— Stripe API Key ——
remote:          - samples/python-flask/src/config.py:9
```

Five locations were flagged, all the same value: the source literal, the two copies inside the committed SARIF, and the two copies in documentation.

What matters is what was **not** flagged.
`src/config.py` contains two credentials on adjacent lines:

Line | Literal                           | Blocked
-----|-----------------------------------|--------
8    | a plaintext production password   | no
9    | a token with an `sk_live_` prefix | yes

This is an independent confirmation of the strongest secrets finding in this repository.
GitHub secret scanning, Semgrep community rules in Python, TypeScript, Java and C#, all reach the same conclusion: **detection keys on recognisable vendor credential formats, not on what a variable holds.**

A plaintext production database password in a variable named `DATABASE_PASSWORD` passes every detector measured so far.

### How this repository resolves the block

The secret is **not** removed, and its value is **not** weakened.

The bench's core rule is that every number comes from scanning the committed source.
Semgrep reports that literal on the Python sample.
Mutating the source until no detector matches would delete the finding the case exists to measure.

The correct resolution is the one GitHub documents: follow the unblock URL in the rejection message and allow the secret as **used in tests**.
One bypass covers all five locations, because they are one value.

Push protection stays enabled for the repository.
This is a security repository, so a genuinely leaked credential is a real risk, and the protection is worth keeping for everything that is not a deliberately planted sample.

### Convention for planted credentials

- Planted secrets live in a sample's `src/`, never in a real configuration file that something might load.
- They stay realistic, because realism is the measurement.
- A vendor shaped credential will block the push.
  Record the bypass, do not weaken the sample.
- Note which detector caught it.
  That is a free measurement from a tool the bench cannot otherwise run.

### CodeQL

`.github/workflows/codeql.yml` runs CodeQL through `github/codeql-action`, which is published by the `github` organisation and therefore satisfies the actions policy in [AGENTS.md](../AGENTS.md).

Running CodeQL both here and locally is deliberate, and the two are not expected to agree.

Where           | Configuration             | Question it answers
----------------|---------------------------|-------------------------------------------
GitHub workflow | Default query suite       | What is obtained by enabling code scanning
Local CLI       | `security-extended` suite | What the engine is capable of

The Semgrep pack measurements already showed how much configuration matters: `p/python` alone found one of ten expected findings on the Python sample, while adding `p/default` and `p/secrets` found five.
Reporting a tool at its narrowest setting understates it, and reporting it at its broadest overstates what a team gets by ticking a box.
Both numbers are worth having, and only the platform can produce the first one.

CodeQL does not support PHP, so `php-symfony` is permanently out of scope for it.

## GitLab

Group: `gitlab.com/devpro-labs`, on an Ultimate open source licence.

### Advanced SAST is the most important tool in the bench

`.gitlab-ci.yml` enables it with `GITLAB_ADVANCED_SAST_ENABLED: 'true'`.

Advanced SAST performs **cross-function and cross-file taint analysis**, which is precisely the capability every level 4 case in this repository is constructed to require.
CodeQL and Opengrep have it too, so the three can be compared.

It also supports every language in the corpus: C#, Java, JavaScript, TypeScript, PHP, Python.
This repository previously recorded that Advanced SAST did not cover PHP.
That was inherited from older documentation and is now wrong: PHP is supported, with documented limitations around dynamic file inclusion and case-insensitive name resolution.

### What it is expected to change

CodeQL and Opengrep already report the end of level 4 flows, so the first question is whether Advanced SAST also does without a rule written for the sample.

Level 5 is the real question.
Judging whether a guard is adequate is a different problem from following a value.
Opengrep reports the guarded sink and its correct counterpart alike, so a tool that reports only the first would be the first to separate them in every language.

### Results are converted, not screenshotted

GitLab analyzers emit `gl-sast-report.json` rather than SARIF.
`scripts/import_gitlab_sast.mjs` converts it and splits the findings by sample, so Advanced SAST is scored by the same engine as every local tool and lands in the same summary.

Without that step its findings would exist only in the GitLab UI, where they could not be checked against the case manifests, and the comparison would come down to trusting a screenshot.

### Status

Wired but not yet measured.
The pipeline has not run, so no summary has an Advanced SAST row yet.
Nothing in this repository claims a result before a scan output exists to back it.

## Container scan

`.github/workflows/container-scan.yml` runs a tool that is published only as an image, and starts only by hand.
Its first tool is the Semgrep analyzer of the free tier of GitLab, whose rules are maintained by GitLab and are in no registry pack.

- The image is pinned by digest, and the container gets the samples read-only, no network, no capability and no credential.
- On GitHub, the Docker daemon is the one of the virtual machine.
- In a local run, `runner.isolatedDocker` of [.istarci.yml](../.istarci.yml) gives the job a rootless daemon, deleted with the job.
  `~/.istarci/config.yml` has to name the job under `checks.images.untrusted` before the first run, or the image check pulls the image into the daemon of the workstation.
- The barrier is the user namespace of the kernel, which is enough for the image of a known publisher, not for a hostile one.

```yaml
checks:
  images:
    untrusted:
      - repo: <path of the repository>
        jobs: ["container-scan*"]
```

```bash
istarci run --workflow container-scan.yml
```

### Result

Measured on 6.48.0: 7 of the 53 expectations and 3 false positives, against 9 and 3 for the community packs of Semgrep.

- It detects the PHP `shell_exec`, where the community packs detect nothing in PHP, and reports its safe counterpart too.
- It detects nothing above level 3 of the [difficulty ladder](methodology.md).
- In TypeScript, its Express rule reports five responses as cross-site scripting, two of them in the safe counterpart.
  One sends the planted defect, which the case expects where the HTML is built, in another file.

The analyzer ignores `ANALYZER_ARTIFACT_DIR` and writes its report in the directory it scans, so the report directory is mounted as that one.

## Other platform features worth using

The samples are built for SAST, but the corpus supports more.

Feature                          | Platform | Status
---------------------------------|----------|--------------------------------------------------------------
Secret detection                 | Both     | Measured incidentally through push protection and GitGuardian
Dependency scanning              | GitLab   | Template included, a case of vulnerable dependencies in each sample
Container scanning               | Both     | No image built yet
Security dashboard, MR widgets   | GitLab   | Available once a pipeline runs
Code scanning alerts, PR reviews | GitHub   | Available once the workflow runs
