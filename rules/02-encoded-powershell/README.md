# Rule 02: PowerShell Encoded Command Execution

**File:** `proc_creation_win_powershell_encoded_cmd.yml`
**Attack step:** 3, the attacker runs a base64-encoded PowerShell command
**Techniques:** T1059.001 PowerShell, T1027.010 Command Obfuscation
**Level:** high

## What it detects

`powershell.exe` or `pwsh.exe` started with `-EncodedCommand` or any of its 15 abbreviations (`-e`, `-ec`, `-en` … `-encodedcommand`), written with any of the 5 switch characters (`-`, `/`, `–`, `—`, `―`). Encoding hides the real command from anyone reading the command line.

The rule does not check the parent process. In the lab every encoded command was started by `WmiPrvSE.exe`, and the rule catches it because it relies on the command line only.

## Validation

| Dataset | Expected | Result |
|---|---|---|
| Attack (`sysmon_lab`) | 75 | 75: every variant from step 3 (15 spellings × 5 switch characters) |
| Baseline (`sysmon_baseline`) | 0 | 0: `-ExecutionPolicy Bypass`, `-ep bypass` and `-Command Get-Service` are not matched |

`sigma check`: 0 errors, 0 issues.

## Tuning decision

The first version matched `-enco` as a prefix to cover the long spellings and returned 150 events. Half of them were the emulation tool itself: the `Out-ATHPowerShellCommandLineParameter` call that generates each variant has a parameter starting with `-Enco`.

The fix lists all 15 spellings, each followed by a space, so the flag must be a separate word. The tool was not excluded by name, because the command line is controlled by the attacker and a name-based exclusion would create a bypass.

## Blind spots

- **Base64 decoded inside the command:** `-Command` with `[Convert]::FromBase64String` or `IEX` does not use the flag and is not matched.
- **PowerShell without `powershell.exe`:** a program that loads the PowerShell engine directly does not create a `powershell.exe` or `pwsh.exe` process.
