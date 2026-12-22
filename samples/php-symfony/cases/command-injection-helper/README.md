# command-injection-helper

**CWE-78, difficulty 3, cross-function within one file.**

## The defect

```php
// src/Controller/ReportController.php:29, inside convert()
$output = shell_exec($command);

// src/Controller/ReportController.php:41, inside buildCommand()
return self::CONVERTER . ' --format pdf --input ' . $name;
```

`$name` comes from `?name=` on `/reports/convert`.
A value of `x;id` runs `id` as a second command.

## Why it is level 3

The source and the sink are in the action, and the dangerous string is built in a private method.
Everything is in one file, but the value goes through an argument and comes back as a return value.

## The safe counterpart

`src/Safe/SafeReportController.php` keeps the same helper and the same `shell_exec` call, and quotes the value with `escapeshellarg`.
The guard is inside the helper, so a tool that does not follow the call reports the safe file too.

## Measured results

Run `task report` to see which tools find it, as in the [example run](../../../../README.md#example-run).
