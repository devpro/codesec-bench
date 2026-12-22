# Tool notes

Measured behaviour, with the command that produced it.
Anything in this file was observed on this repository, not read from a vendor page.

Tools run as locally installed binaries, each pinned to a version and checked against a SHA256 before it runs, never as a third party container image nor through an install script fetched from a branch.
Each result records the version of the tool that produced it, which the summary of a run reports.
The pipeline installs the same versions, with the actions of [github-workflow-parts](https://github.com/devpro/github-workflow-parts).

## Installing the tools

```bash
# Semgrep 1.190.0 and Bandit 1.9.4 with its SARIF output, with every package they need, each checked against the hashes of tools/requirements.txt
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r tools/requirements.txt
export PATH="$PWD/.venv/bin:$PATH"

mkdir -p "$HOME/.local/bin"
cd "$(mktemp -d)"

# Opengrep 2.2.0, whose release publishes no checksum file, so the hash is the one the pipeline pins
curl -fsSL -O https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86
echo "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74  opengrep_linux_x86" | sha256sum --check
install -m 0755 opengrep_linux_x86 "$HOME/.local/bin/opengrep"

# Trivy 0.76.0, checked against the checksums file of its release
curl -fsSL -O https://github.com/aquasecurity/trivy/releases/download/v0.76.0/trivy_0.76.0_Linux-64bit.tar.gz
curl -fsSL -O https://github.com/aquasecurity/trivy/releases/download/v0.76.0/trivy_0.76.0_checksums.txt
grep " trivy_0.76.0_Linux-64bit.tar.gz$" trivy_0.76.0_checksums.txt | sha256sum --check
tar -xzf trivy_0.76.0_Linux-64bit.tar.gz trivy && install -m 0755 trivy "$HOME/.local/bin/trivy"

# OSV-Scanner 2.8.0, checked against the checksums file of its release
curl -fsSL -O https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64
curl -fsSL https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_SHA256SUMS | grep " osv-scanner_linux_amd64$" | sha256sum --check
install -m 0755 osv-scanner_linux_amd64 "$HOME/.local/bin/osv-scanner"

# CodeQL 2.27.7, the bundle of the CLI with its query packs, checked against the checksum file beside it
curl -fsSL -O https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.2/codeql-bundle-linux64.tar.gz
curl -fsSL -O https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.2/codeql-bundle-linux64.tar.gz.checksum.txt
sha256sum --check codeql-bundle-linux64.tar.gz.checksum.txt
tar -xzf codeql-bundle-linux64.tar.gz -C "$HOME/.local" && ln -sf "$HOME/.local/codeql/codeql" "$HOME/.local/bin/codeql"
```

## Semgrep OSS

Measured on 1.166.0, and on 1.104.0 where noted.

### PHP try/catch cannot be matched structurally

Every structural pattern for a catch clause returns zero results, including a bare `try { ... }`:

```yaml
- pattern: try { ... } catch (\Throwable $E) { ... }   # 0 findings
- pattern: catch (\Throwable $E) { ... }               # 0 findings
- pattern: catch (Throwable $E) { ... }                # 0 findings
- pattern: try { ... }                                 # 0 findings
```

Only a regex works:

```yaml
- pattern-regex: 'catch\s*\(\s*\\?(Throwable|Exception)\s+\$\w+\s*\)'   # matches
```

Verified on a two file fixture containing nothing but a try/catch, so the sample code is not the cause.
Reproduced identically on Semgrep 1.166.0 and Opengrep 1.22.0.

The consequence is that CWE-396 in PHP is only reachable through `pattern-regex`, which also matches inside comments and string literals.

The rule shipped in `samples/php-symfony/.semgrep/rules.yaml` used the structural form and silently found nothing until this was measured, while the documentation claimed it detected the case.
That is the reason this repository generates its tables instead of writing them by hand.

### The readonly promoted property parse bug is fixed in recent versions

Semgrep 1.104.0 fails to parse PHP 8.1 constructor promoted properties:

```text
[WARN] Syntax error at line src/Service/ApiClient.php:25
Partially scanned: 4 files only partially analyzed due to parsing or internal Semgrep errors
```

Line 25 is `private readonly HttpClientInterface $httpClient,`.

Semgrep 1.166.0 reports `<none>` partially analyzed on the same sample, so the bug is fixed.
This repository previously documented the bug as specific to Opengrep.
It was not: it affected Semgrep too, and the accurate statement is that it is version dependent.

### Community packs find nothing on PHP, and the pack selection is not the reason

Zero results on the PHP sample with the language pack alone, and still zero with `p/default`, `p/secrets` and `p/owasp-top-ten` added.
The community column is configured at its broadest in `sample.yaml` precisely so that a zero cannot be blamed on a stingy rule selection.

SSRF detection needs cross-file taint tracking, which is a paid tier feature of Semgrep, and a free one of [Opengrep](#cross-file-taint-reaches-level-4-in-five-languages).

On 1.190.0 the packs report 2 findings on the sample, both on `shell_exec`: the vulnerable call, with another CWE, and its safe counterpart.

### Pack selection matters enormously on Python

On the Python sample the same argument goes the other way:

Configuration                        | Findings
-------------------------------------|---------
`p/python` alone                     | 1
`p/security-audit`                   | 1
`p/secrets`                          | 2
`p/default`                          | 4
`p/default` and `p/secrets` together | 5

Measuring the community tier with only the language pack would have understated it by a factor of five.
Anyone comparing tools should check which packs the comparison used before believing the numbers.

### An unresolvable rule pack aborts the entire scan, silently

`p/express` and `p/spring` do not exist.
The registry answers 404, and Semgrep then abandons the whole run rather than continuing with the packs that did resolve:

```text
[ERROR] Failed to download configuration from https://semgrep.dev/c/p/express HTTP 404.
[ERROR] invalid configuration file found (1 configs were invalid)
```

The damaging part is what it writes.
The same invocation without `p/express` reports 4 findings; with it, Semgrep exits 7 and still produces a well formed SARIF file containing zero results.

A harness that ignores the exit status records that as "the tool found nothing".
This one did, briefly, and reported 0 of 8 on the TypeScript sample before the cause was found.
`scripts/run_scan.sh` now refuses to record output from any scanner exiting above 1, since 0 and 1 are the only conventional non-error codes.

Anyone comparing tools should check the exit status as well as the finding count.

Every pack is now verified to resolve before it is added to a `sample.yaml`.
Two of the plausible looking framework packs tried so far, `p/express` and `p/spring`, do not exist.

### Template literal interpolation is not covered for XSS

`src/render.ts` in the TypeScript sample interpolates a query parameter into HTML:

```typescript
const heading = `<h1>Results for ${term}</h1>`;   // not reported
```

This is reflected XSS at level 2 of the ladder, in the best supported language, and it is missed.

String concatenation into HTML is a heavily covered pattern, because `+` is an operator a rule can match on.
Template interpolation is syntax, and `${...}` appears not to be reached by the rules covering the concatenation form.

The two spellings are equivalent and idiomatic TypeScript prefers the template literal, so writing the idiomatic version loses the detection.

### Secret detection keys on vendor prefixes, not on variables

In `src/config.py` of the Python sample, two adjacent lines are treated completely differently:

```python
DATABASE_PASSWORD = "pr0d-Reporting-2024!"                        # not reported
SERVICE_API_TOKEN = "sk_live_9f2a4c8e1b7d3f6a0c5e8b2d4f7a1c9e"    # reported, twice
```

The token matches `sk_live_`, a recognisable provider prefix, and fires two separate rules.
The plaintext production password in a variable named `DATABASE_PASSWORD` fires nothing.

The TypeScript sample replicates this exactly:

```typescript
export const JWT_SIGNING_SECRET = "s3cr3t-jwt-signing-key-do-not-share";   // not reported
```

The Java sample makes it three:

```java
private static final String SIGNING_KEY = "reporting-signing-key-2024";   // not reported
```

The C# sample makes it four, and is the most striking of them:

```csharp
"Server=reporting-db.internal;...;Password=Pr0d-Reporting-2024;"   // not reported
```

That value carries the literal keyword `Password=`, the most recognisable credential shape there is, and is still unreported.

Four languages, four rule sets, the same behaviour.
This is worth knowing before relying on a secrets scanner: it recognises vendor credential formats, it does not reason about what a variable holds.

### Rule coverage is not uniform across ecosystems

The same defect class at the same ladder level is covered inconsistently:

Defect                               | Language   | Detected
-------------------------------------|------------|-----------
`createHash("md5")`                  | TypeScript | yes
`Cipher.getInstance("DES/ECB/...")`  | Java       | yes, twice
`MD5.Create()`                       | C#         | no
Unhardened `DocumentBuilderFactory`  | Java       | yes
`XmlResolver = new XmlUrlResolver()` | C#         | no

The two XML entries are worth separating.
Java is caught for an **absence** of hardening calls; C# undoes a safe platform default with an explicit assignment and is not caught.
Both are single expressions with named types, so both are syntactically reachable, and only the absence form is covered.

A tool comparison run in one language does not transfer to another.

### A rule can appear to detect a level 5 defect while flagging everything

`unsafe-path-combine` reports the vulnerable path read in the C# sample, which scored as the only level 5 detection in the bench.

It also reports the correctly guarded counterpart:

```text
src/ReportFileService.cs:30          broken guard      reported
src/Safe/SafeReportFileService.cs:26 correct guard     reported
```

The rule flags path operations indiscriminately and is not reading the guard at all.

Without a safe counterpart to compare against, this would have been recorded and published as a genuine level 5 result.
It is the strongest argument in this repository for pairing every case.

## Opengrep

### Cross-file taint reaches level 4 in five languages

Measured on 2.2.0, with the taint rules in the `.semgrep/rules.yaml` of each sample.

`--enable-interfile` follows a value across files, for the rules whose options set `interfile: true`.
Opengrep then reports the sink of the level 4 case in PHP, Python, TypeScript, Java and C#.
Semgrep OSS 1.190.0, with the same rules, reports none of them through taint, and the PHP one only through a syntactic rule on the concatenation.

It does not judge a guard: in each of the five samples it reports the guarded sink of the level 5 case, and the correctly guarded counterpart as well.

The rules name the sources and the sinks of the frameworks, and never a function of the sample.
They were still written for these samples, so the result measures the engine, not what a team gets without writing rules.

### The project root decides whether Python imports resolve

Opengrep resolves a Python import from the project root, which is the git repository by default.
The modules of the Python sample are in `src`, so the scan finds nothing across files, without a warning:

Command                                 | Findings on `python-flask`
----------------------------------------|---------------------------
`--enable-interfile`                    | 0
`--enable-interfile --project-root=src` | 5

The four other samples give the same findings with both.

### The same rules give the same findings inside one file

Measured on 1.22.0, with the syntactic rules of the PHP sample alone.

Opengrep scores identically to Semgrep with the same custom rules: 3 of 5 detected, 1 false positive.
It is a drop-in replacement for this workload, with the same rule format, the same `--config` flag and the same SARIF output.

### The readonly parse bug is still present, and does not matter here

```text
[WARN] Syntax error at line src/Service/ApiClient.php:25
[WARN] Syntax error at line src/Controller/ApiController.php:22
Partially scanned: 4 files only partially analyzed due to parsing or internal Opengrep errors
```

Opengrep 1.22.0 still fails on `private readonly Type $var`, unlike current Semgrep.

This repository previously concluded that Opengrep "is not usable for PHP 8.1+ codebases at this time".
That conclusion is wrong.
Analysis recovers after the failed constructor and continues through the rest of the file, and Opengrep finds every result Semgrep finds on this sample.

Partial analysis is still a real risk, since a defect inside an unparsed region would be missed silently.
The honest statement is that coverage is incomplete and the tool does not fail loudly about it, not that the tool is unusable.

## Bandit

Configured for the Python sample, which is the only language it reads.

## Tools evaluated and set aside

Tool                       | Reason
---------------------------|------------------------------------------------------------------------------------------------
PHPStan                    | Type checker, no taint analysis outside the paid tier, no security rules in the free extensions
Psalm                      | Has genuine inter-procedural taint analysis, produced zero findings on the PHP sample
CodeQL                     | Does not support PHP at all
MegaLinter security flavor | Ships no PHP application SAST, only repository level tools

## Commercial tools

Identified as capable of PHP cross-file taint analysis, not tested because they require paid licences: Snyk Code, Checkmarx One, Veracode.
GitLab Advanced SAST is Ultimate tier only.

This file previously stated that it does not cover PHP.
**That is wrong**, and was inherited from older documentation.
Advanced SAST supports C#, C/C++, Go, Java, JavaScript, TypeScript, Objective-C, PHP, Python, Ruby and Swift, with documented PHP limitations around dynamic file inclusion and case-insensitive name resolution.

It therefore covers every language in this corpus, and performs the cross-function and cross-file taint analysis that every level 4 case here is built to require.
It is wired up in `.gitlab-ci.yml` and not yet measured.
See [platforms.md](platforms.md).

## GitHub secret scanning

Measured incidentally, by being blocked.

Push protection rejected the first push of the Python sample over `samples/python-flask/src/config.py:9`, the token with an `sk_live_` prefix.
It did not object to line 8, a plaintext production database password.

That is a fifth independent confirmation of the secrets finding above, from a detector built by a different vendor on a different codebase.
The full account, and why the secret was kept rather than removed, is in [platforms.md](platforms.md).

## GitGuardian

Measured incidentally, through an incident raised on the GitHub repository.

It reported the `sk_live_` token from the Python sample in commit `4c7fa60`, in `results/python-flask/semgrep-community.sarif`.
That commit deleted the file: GitGuardian scans the removed lines of a diff as well as the added ones, so deleting a copy of a secret raises an incident of its own.
The literal in `samples/python-flask/src/config.py:9` stays in place, for the reasons given in [platforms.md](platforms.md).

## gitleaks

Measured on 8.30.1, run by IstarCI on each push and by hand on single commits.

`gitleaks git` reads the patch of each commit and reports only the lines it adds.
On `0fa7de2`, the commit that added the Python sample, the `stripe-access-token` rule reports the `sk_live_` token three times: `src/config.py:9`, the case README and `docs/tool-notes.md`.
On `4c7fa60`, which deleted a SARIF file holding the same token, it reports nothing, while GitGuardian raised an incident on that commit.
A secret that is only removed by a commit is therefore seen by GitGuardian and not by gitleaks.

## OSV-Scanner

Measured on 2.8.0, dependency scanning only.

It detects the six vulnerable dependencies Trivy detects.
Unlike Trivy, it reads the `PackageReference` of a `.csproj` without a lock file.

Its SARIF names the manifest without a line, and with the absolute path of the machine.
The bench matches such a finding on the file and the advisory, and `scripts/run_scan.sh` removes the path.

## SonarQube

Measured on 26.12.0 Community, with the profile "Sonar way comprehensive".

It detects one expectation of 31: the database password of the Python sample (`python:S2068`), and not the token on the next line.
It reports none of the planted injections, in any of the three languages.

- `typescript:S4790` reports the MD5 of the TypeScript sample at its line, with CWE-1240, which the case does not accept: a partial detection.
- Two of its 7 false positives come from security rules, `python:S4502` and `typescript:S5689`, and five from quality rules, which the bench counts as for any tool.

`task scan:one SAMPLE=<sample> TOOL=sonarqube` needs `SONAR_HOST_URL` and `SONAR_TOKEN`, and is skipped without them.
IstarCI gives both to its jobs, for the server of the machine, as [.istarci.yml](../.istarci.yml) asks.
The scanner comes with `npm ci`, and `scripts/import_sonarqube.mjs` reads the issues and the hotspots through the API, with the CWE of each rule.
Community leaves the CWE out of `api/rules/show`, so it is read from the `cwe` facet of `api/rules/search`.

The analysis token IstarCI gives to a job may not read the Security Hotspots, which needs a user token.
The scan then says that hotspots are not measured, because a missing finding must not look like a missed one.
Nothing was hidden in this run: `istarci sonarqube report <project> --all` lists no hotspot in the three projects.

Java and C# are left out: the first needs compiled classes, the second a scanner that drives the build.

## Trivy

Measured on 0.73.0, dependency scanning only.

Trivy detects every dependency case it can see: PyYAML in Python, lodash and axios in TypeScript, Newtonsoft.Json in C#.
Four of four, on the category it addresses.

Its overall ratio in a summary looks far worse than that, because it is scored against the SAST expectations in the same samples.
The per category breakdown exists for exactly this reason.

### A manifest is not enough, a lock file is

The first run detected nothing outside Python:

Sample             | Manifest present | Lock file present | Detected
-------------------|------------------|-------------------|---------
python-flask       | requirements.txt | not needed        | yes
typescript-express | package.json     | no                | **no**
dotnet-aspnet      | Reporting.csproj | no                | **no**

Adding `package-lock.json` took TypeScript from nothing to 32 findings.
Enabling `RestorePackagesWithLockFile` and restoring took C# from nothing to one.

A `PackageReference` or a `dependencies` entry is invisible on its own.
Only `requirements.txt` works unaided, because a pip requirement is already a resolved pin.

This is worth knowing before trusting a green dependency scan: a repository that does not commit lock files may be reporting clean because there was nothing to read.

### Maven scanning needs a warm local cache, and fails hard without one

The first attempt on `java-spring` produced nothing at all:

```text
FATAL Error remote Maven repository returned 429 Too Many Requests for
  .../spring-boot-starter-parent-3.4.1.pom
```

Trivy resolves the parent POM over the network to compute the effective dependency set.
Maven Central rate limited the request, trivy aborted, and no output was written.

That was recorded as **unmeasured, not as a miss**, because the sample pins log4j-core 2.14.1 and publishing a zero caused by an HTTP 429 would have been a false result.

Trivy exits 1 both when it has findings and when it fails fatally, so the exit code cannot distinguish the two.
Only the absent output file does, which is why `scripts/run_scan.sh` refuses to record a scan that wrote nothing.

After installing Maven and running `mvn dependency:resolve` once to warm `~/.m2`, the same command reported 70 findings and detected Log4Shell at `pom.xml:47`.

The scan now runs with `--offline-scan`, set in the `sample.yaml` of the sample.
Trivy then reads `pom.xml` alone, still finds Log4Shell and the three other advisories of log4j-core 2.14.1, 7 findings in all, and never reaches Maven Central, whose rate limit a shared runner address hits as easily as a workstation.

The lesson is about the harness as much as the tool.
A dependency scan can fail for reasons that have nothing to do with the code, and a harness that records the empty result would publish a clean bill of health for a manifest containing the most consequential vulnerability of the last decade.

### The planted defect was 1 finding in 64

The same run reported 63 further advisories, all against transitive dependencies of an ordinary, current Spring Boot starter:

Package                                     | Advisories
--------------------------------------------|-----------
`org.apache.tomcat.embed:tomcat-embed-core` | 26
`org.springframework:spring-webmvc`         | 12
`org.springframework:spring-expression`     | 3
others                                      | 22

Every one of them is reported against `pom.xml:1`, because a transitive dependency has no declaration line to point at.

Two consequences worth knowing.

The deliberately planted Log4Shell is **one finding in sixty four**, and the only reason it stands out here is that this repository declared in advance exactly where it was.
On a real project it arrives in the same undifferentiated list.

Transitive findings are **indistinguishable by location**.
Any workflow that triages by file and line has nothing to work with, and the bench itself can only score direct dependencies for the same reason.

### Dependency findings decay, source findings do not

Trivy reports CVE-2026-27205 against Flask 3.0.3, which was current when this sample was written.

Nothing in the repository changed.
The advisory database did.

This is the structural difference between SCA and SAST in this bench, and it is why dependency cases are exempt from the safe counterpart rule.
A patched version is only safe until it is not, so a safe counterpart would silently decay into a false measurement.
