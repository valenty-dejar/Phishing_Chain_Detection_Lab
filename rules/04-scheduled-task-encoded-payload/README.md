# Rule 04: Scheduled Task Created With Base64 Decoding and Execution

**Attack step:** 5, the attacker creates a scheduled task that runs encoded PowerShell
**Techniques:** T1053.005 Scheduled Task, T1059.001 PowerShell
**Level:** high

## What it detects

`schtasks.exe` creating a task whose command decodes base64 (`FromBase64String`) and runs the result as code (`IEX(`). Legitimate tasks start a program or a script file, not code assembled from encoded data.

## Validation

| Dataset | Expected | Result |
|---|---|---|
| Attack (`sysmon_lab`) | 1 | 1: `schtasks.exe /Create /TN "ATOMIC-T1053.005"` started by `cmd.exe` |
| Baseline (`sysmon_baseline`) | 0 | 0: `DailyBackup` (`robocopy`) and `WeeklyCleanup` (`powershell.exe -File`) are not matched |

`sigma check`: 0 errors, 0 issues.

## Tuning decision

`IEX` is matched with an opening bracket. Without it, the string also matches `msiexec` and random temporary folder names.

The task reads its payload from the registry with `Get-ItemProperty`. This was not used: it is specific to this malware family and is common in legitimate admin scripts.

## Blind spots

- **Tasks created without `schtasks.exe`:** PowerShell `Register-ScheduledTask`, the COM API or WMI do not start `schtasks.exe`.
