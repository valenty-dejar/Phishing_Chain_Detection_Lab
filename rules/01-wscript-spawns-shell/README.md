# Rule 01: Windows Script Host Spawning Shell or Reconnaissance

**Attack step:** 2, the user opens `invoice.pdf.js` and the script performs reconnaissance
**Techniques:** T1059.007 JavaScript, T1059.005 Visual Basic, T1082, T1016, T1033, T1049, T1057, T1135

| File | Level | Fires on |
|---|---|---|
| `proc_creation_win_wsh_spawn_shell.yml` | medium | `wscript.exe` or `cscript.exe` starting a shell or a reconnaissance utility |
| `proc_creation_win_wsh_spawn_recon.yml` | high | the same, but only when the command line runs reconnaissance |

## What it detects

Malicious script attachments use the Windows Script Host to run system commands right after they are opened, while legitimate scripts rarely need to start a shell. The medium rule flags any such start for review. The high rule flags the case where the script collects information about the user, host or network, which is the first thing the attack does in step 2.

## Validation

| Rule | Attack (`sysmon_lab`) | Baseline (`sysmon_baseline`) |
|---|---|---|
| medium | 21 of 21 | 1 false positive: `wscript C:\Scripts\admin.vbs` starting `cmd /c echo ok` |
| high | 15 of 21 | 0 |

`sigma check`: 0 errors, 0 issues for both rules.

The high rule does not fire on 6 of the 21 commands: five `dir` listings and one `net use`. Both are common in legitimate logon and admin scripts, so they are left to the medium rule.

## Tuning decision

The false positive from `admin.vbs` was not excluded. `C:\Scripts` is writable by a regular user, so an attacker could overwrite `admin.vbs` with malicious code and keep the same path. A path-based exclusion would create a bypass.

Instead, alerts are separated by severity: the medium rule is a signal to review, and the high rule marks the case that matches the attack.

## Blind spots

- **Programs not in the list,** such as `mshta.exe`, `rundll32.exe` or `regsvr32.exe`, which scripts can also use to run code.
- **A renamed copy of `wscript.exe` or `cscript.exe`:** Sysmon records the parent only by path, without its original file name.
- **PowerShell reconnaissance cmdlets** such as `Get-CimInstance` or `Get-LocalUser`: the high rule matches command-line utilities only, because the lab data contains no cmdlet-based reconnaissance.
