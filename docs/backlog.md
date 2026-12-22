# Backlog

Known gaps and planned work.

## Tools

- **SonarQube** is wired for PHP, Python and TypeScript, and not yet measured: it needs a run of IstarCI.
  Java needs compiled classes, and C# the scanner that drives the build.
- **The container scan** is wired with the Semgrep analyzer of GitLab, and not yet measured, see [platforms.md](platforms.md#container-scan).
- **GitLab Advanced SAST** is wired in `.gitlab-ci.yml` and not yet measured.
  It supports every language in the corpus, and is the direct comparison for the cross-file results of CodeQL and Opengrep.
- **CodeQL** is measured at `security-extended`.
  The default suite of `.github/workflows/codeql.yml` is not scored, because its results stay on GitHub, see [platforms.md](platforms.md#codeql).
- **Wiz CLI** has a binary with a published SHA256, and needs credentials.
  Whether its scan of a directory covers source code is to be confirmed.
- **Snyk Code** has a free tier worth measuring, unlike the other commercial tools.
- **SpotBugs with find-sec-bugs** for `java-spring`, and **Roslyn security analysers** for `dotnet-aspnet`, both analyse compiled output.

## Rules

- The custom rules cover dataflow only.
  Rules for the secrets, the weak cryptography and the prototype pollution would show how far a rule author gets on the rest.
- No rule tells a guard that holds from one that does not, which is what level 5 asks.

## Scoring

- A taint engine reports where a flow ends, and names its start in the `codeFlows` of the SARIF, which the scorer does not read.
  Reading them would show whether a tool that misses `ssrf-source` knows the source.

## Samples

Another language is lower value than another tool, because the ladder result is replicated in five of them.

- A hardcoded credential at level 1 in `php-symfony`, the only sample without one.
- The `unexpected` count stays useful only if samples grow ordinary code alongside the planted defects.

## Categories

No secrets or IaC case exists, so those branches of the case format are unexercised.
The Python `hardcoded-credential` case is the closest thing, and is categorised as `sast`.
