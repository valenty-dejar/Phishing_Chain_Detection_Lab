# Rule 01: Windows Script Host Spawning Shell or Reconnaissance Utility

**File:** `proc_creation_win_wsh_spawn_shell.yml`
**Attack step:** 2, the user opens `invoice.pdf.js` and the script performs reconnaissance
**Techniques:** T1059.007 JavaScript, T1059.005 Visual Basic
**Level:** medium

## What it detects

`wscript.exe` or `cscript.exe` starting a command shell, PowerShell or a reconnaissance utility. Malicious script attachments use the Windows Script Host to run system commands right after they are opened, while legitimate scripts rarely need to start these programs.

## Logic

| Block | Condition | Reason |
|---|---|---|
| `selection_parent` | `ParentImage` ends with `\wscript.exe` or `\cscript.exe` | The process was started by the Windows Script Host |
| `selection_child_image` | `Image` ends with `\cmd.exe`, `\powershell.exe`, `\pwsh.exe` or a reconnaissance utility | What the script started |
| `selection_child_original_name` | `OriginalFileName` is one of the same programs | Still matches if the program is copied under another name |

Condition: the parent matches and at least one of the child blocks matches.

Not used on purpose:

- **Script location and name** (`Downloads`, `.pdf.js`): an attacker with user rights can place and name a script anywhere.
- **Parent of the script host:** in the lab it is `cmd.exe` started by Atomic Red Team; in a real attack it would be `explorer.exe`, the same as for a legitimate script opened by the user.
- **Integrity level:** the lab tests ran with `High` integrity, while a real attachment usually runs with `Medium`.

## Validation

| Dataset | Expected | Result |
|---|---|---|
| Attack (`sysmon_lab`) | 21 | 21: every `cmd.exe` started by `wscript.exe` in step 2 |
| Baseline (`sysmon_baseline`) | 0 | 1 false positive: `wscript C:\Scripts\admin.vbs` starting `cmd /c echo ok` |

`sigma check`: 0 errors, 0 condition errors, 0 issues.

## Tuning decision

The false positive from `admin.vbs` was not excluded. `C:\Scripts` is writable by a regular user, so an attacker could overwrite `admin.vbs` with malicious code and keep the same path. A path-based exclusion would create a bypass.

Instead, alerts are separated by severity: this rule stays at `medium` as a signal to review, and a companion `high` rule covers the case where the script runs reconnaissance commands.

## Blind spots

- **Execution through WMI or COM:** a script can start a program through WMI instead of starting it directly. The parent is then `WmiPrvSE.exe`, not the script host, and this rule does not fire. The lab data shows the same pattern for the encoded PowerShell runs in step 3.
- **Programs not in the list,** such as `mshta.exe`, `rundll32.exe` or `regsvr32.exe`, which scripts can also use to run code.
- **A renamed copy of `wscript.exe` or `cscript.exe`:** Sysmon records the parent only by path, without its original file name.
