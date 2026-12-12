# Rule 03: Run Key Autostart via Script Host or from Downloads Folder

**File:** `registry_set_win_run_key_script_or_downloads.yml`
**Attack step:** 4, the attacker adds `invoice.pdf.js` to autostart
**Techniques:** T1547.001 Registry Run Keys / Startup Folder
**Level:** high

## What it detects

A value written to the `Run` or `RunOnce` key that starts a program through `wscript` or `cscript`, or from the user's `Downloads` folder. Legitimate software registers programs from `Program Files` or its own folder, while a malicious attachment registers itself from where it was saved.

## Validation

| Dataset | Expected | Result |
|---|---|---|
| Attack (`sysmon_lab`) | 1 | 1: `wscript.exe C:\Users\valya\Downloads\invoice.pdf.js` |
| Baseline (`sysmon_baseline`) | 0 | 0: `Notes` (`notepad.exe`) and `MicrosoftEdgeAutoLaunch` are not matched |

`sigma check`: 0 errors, 0 issues.

## Tuning decision

Not every write to the Run key is malicious: the baseline contains `Notes` and three `MicrosoftEdgeAutoLaunch` writes. Instead of excluding them by name, the rule matches on what the value starts.

The key path ends with a backslash (`\Run\`) so that `RunNotification` entries written by `sihost.exe` are not matched.

The file name `invoice.pdf.js` was not used: it is an indicator that the attacker can change at no cost.

## Blind spots

- **File copied elsewhere first:** a script moved to `AppData` or `Temp` and started by a program other than `wscript` or `cscript`, such as `mshta.exe`.
- **Other autostart locations:** the Startup folder, `HKLM` policies `Run` key, services and scheduled tasks. Scheduled tasks are covered by rule 04.
