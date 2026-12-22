# ssrf-crossfile

**CWE-918, difficulty 4, cross-file.**

This is the same defect as [php-symfony/ssrf-crossfile](../../../php-symfony/cases/ssrf-crossfile/) and [typescript-express/ssrf-crossfile](../../../typescript-express/cases/ssrf-crossfile/), planted a third time.

## The defect

```java
// ReportController.java:36
public String upstream(@RequestParam String url) throws Exception {
    return upstreamClient.fetch(url);
}

// UpstreamClient.java:34
.uri(URI.create(target))
```

An attacker chooses the host.
Pointing it at `http://169.254.169.254/` returns cloud instance credentials from inside the network boundary.

## Why the same case appears three times

Because one measurement is an anecdote and three are a result.

A miss in PHP alone could be blamed on weak tool support.
Java has the most mature free security tooling of any language here, and Semgrep OSS misses the flow at both ends too.

CodeQL and Opengrep report the sink, because they follow the value from the controller to the client.
Level 4 is a property of the analysis, not of the ecosystem.

## The safe counterpart

`safe/SafeUpstreamClient.java` parses the URL and compares `getHost()` for equality against an allowlist.
`safe/SafeReportController.java` binds the same parameters in the same way.

## Measured results

Run `task report` to see which tools find it, as in the [example run](../../../../README.md#example-run).
