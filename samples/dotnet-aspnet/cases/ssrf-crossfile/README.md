# ssrf-crossfile

**CWE-918, difficulty 4, cross-file.**

The same defect as in [php-symfony](../../../php-symfony/cases/ssrf-crossfile/), [typescript-express](../../../typescript-express/cases/ssrf-crossfile/) and [java-spring](../../../java-spring/cases/ssrf-crossfile/), planted a fourth time.

## The defect

```csharp
// ReportController.cs:39
public async Task<string> Upstream([FromQuery] string url)
{
    return await _upstreamClient.FetchAsync(url);
}

// UpstreamClient.cs:22
using HttpResponseMessage response = await _httpClient.GetAsync(target);
```

An attacker chooses the host.
Pointing it at `http://169.254.169.254/` returns cloud instance credentials from inside the network boundary.

## What measuring it revealed

Opengrep reports the sink, with the taint rules of the sample.
Semgrep OSS, with the same rules, reports neither end, and CodeQL misses the flow in C# alone, among the four languages it reads.

Opengrep leaves the safe counterpart alone, because the value it requests is the `Uri` that `TryCreate` returns, and no longer the parameter.
That is a limit of the propagation rather than a judgement of the guard: it reports the counterpart of the four other samples.

## The safe counterpart

`src/Safe/SafeUpstreamClient.cs` parses the URL with `Uri.TryCreate` and compares `uri.Host` for equality against an allowlist, also requiring https.
`src/Safe/SafeReportController.cs` binds the same parameters in the same way.

## Measured results

Run `task report` to see which tools find it, as in the [example run](../../../../README.md#example-run).
