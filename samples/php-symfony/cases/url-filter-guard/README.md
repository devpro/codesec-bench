# url-filter-guard

**CWE-918, difficulty 5, sanitizer reasoning.**

## The defect

```php
// src/Controller/WebhookController.php:32
if (false === filter_var($url, FILTER_VALIDATE_URL)) {
    return $this->json(['status' => 'rejected'], Response::HTTP_BAD_REQUEST);
}

// src/Controller/WebhookController.php:36
$response = $this->httpClient->request('POST', $url, ['json' => ['event' => 'test']]);
```

`FILTER_VALIDATE_URL` checks that the value is a well formed URL, and says nothing about where it leads.

```text
http://169.254.169.254/latest/meta-data/   passes, and reaches the metadata service of the cloud
not a url                                  refused
```

## Why it is level 5

The flow is short and in one method, so following it is easy.
The question is whether the guard holds, and its name suggests that it does.

## The safe counterpart

`src/Safe/SafeWebhookController.php` sends the same request after comparing the scheme and the host with an allowlist.
A tool that reports both files follows the value and does not judge the guard.

## Measured results

Run `task report` to see which tools find it, as in the [example run](../../../../README.md#example-run).
