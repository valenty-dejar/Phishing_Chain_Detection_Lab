# Lab Walkthrough

This document describes how the lab work was done, step by step: how the attack was emulated, how the data was collected, what the data contains, how each detection rule was chosen and written, and how it was validated.

## 1. Lab setup

| Component | Details |
|---|---|
| Virtual machine | Windows 11 ARM64, local account, UTM |
| Telemetry | Sysmon v15.22 (`Sysmon64a.exe`) with [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) |
| Emulation | Invoke-AtomicRedTeam, AtomicTestHarnesses |
| Analysis | Splunk Enterprise outside the VM, indexes `sysmon_lab` and `sysmon_baseline` |
| Rule conversion | sigma-cli with the `splunk` and `sysmon` plugins |

Before testing, the VM was cloned and isolated: host-only networking, clipboard sharing disabled, no shared folders, no USB passthrough.

## 2. Attack emulation

All steps were run in one elevated PowerShell session with a common start time (`$start = Get-Date`), so the whole attack ends up in one dataset.

| Step | Technique | What was run | What Sysmon recorded |
|---|---|---|---|
| 2 | T1059.007 JavaScript | `xpexplore.js` copied to `Downloads\invoice.pdf.js`, Atomic test #3 run against this file | Event 1: `wscript.exe` started `cmd.exe` 21 times, which started `ipconfig`, `net`/`net1`, `tracert`, `netstat`, `tasklist`, `systeminfo` |
| 3 | T1059.001 PowerShell | Atomic test #15 run for every combination of 15 parameter spellings and 5 switch characters | Event 1: all 75 runs recorded, 5 per spelling |
| 4 | T1547.001 Registry Run Keys | Atomic test #1 with `command_to_execute = wscript.exe ...\Downloads\invoice.pdf.js` | Event 13: `reg.exe` wrote `HKU\...\CurrentVersion\Run\Atomic Red Team` |
| 5 | T1053.005 Scheduled Task | Atomic test #7 | Event 1: `cmd.exe` started `schtasks.exe /Create /TN "ATOMIC-T1053.005"` with a Base64-decoding PowerShell command. The registry write was not recorded |

## 3. Data collection

Two datasets were collected: the attack dataset, where every rule must fire, and a baseline of legitimate activity, where no rule should fire.

### 3.1 Attack dataset

1. All Sysmon events since `$start` were collected with `Get-WinEvent`: 2888 events.
2. Each event was converted to one line of JSON, with every Sysmon field as a named JSON field and the event time as `TimeCreated` in UTC.
3. The file `attack_chain.json` was copied out of the VM through a dedicated empty shared folder, connected only for the transfer and disconnected right after it.
4. The file was uploaded to Splunk: index `sysmon_lab`, source type `sysmon_json`, event time taken from `TimeCreated` (`TIMESTAMP_FIELDS = TimeCreated`).
5. Check: `index=sysmon_lab | stats count` returned 2888, matching the export.

### 3.2 Baseline dataset for false positive testing

For each rule, legitimate actions that look similar to the attack were performed on purpose, so that false positives can be checked against realistic lookalikes and not only against idle background activity.

| Rule | Legitimate lookalike | What was run |
|---|---|---|
| 01: script host starts programs | Built-in Windows script run by `cscript.exe` | `cscript C:\Windows\System32\slmgr.vbs /dli` |
| 01: script host starts programs | Administrative VBScript that starts `cmd.exe` | `wscript C:\Scripts\admin.vbs`, which runs `cmd /c echo ok > %TEMP%\admin.txt` |
| 02: encoded PowerShell | PowerShell started with `-ExecutionPolicy`, which also begins with `-E` | `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-Date"` |
| 02: encoded PowerShell | PowerShell with the short alias `-ep` | `powershell.exe -ep bypass -c "Get-Process \| Select-Object -First 1"` |
| 02: encoded PowerShell | Plain administrative PowerShell command | `powershell.exe -NoProfile -Command "Get-Service \| Select-Object -First 3"` |
| 03: autostart registry key | Program from a system folder added to `Run` | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v "Notes" /d "C:\Windows\System32\notepad.exe"` |
| 03: autostart registry key | Third-party application installed from the official website | Spotify. No `Run` entry was recorded during its installation |
| 04: scheduled task | Backup task | `schtasks /create /tn "DailyBackup" /tr "robocopy C:\Users\valya\Documents C:\Backup /MIR" /sc daily /st 03:00` |
| 04: scheduled task | Task that runs a PowerShell script openly, without `IEX` or Base64 | `schtasks /create /tn "WeeklyCleanup" /tr "powershell.exe -NoProfile -File C:\Scripts\cleanup.ps1" /sc weekly` |

General activity in the same session: browsing in Edge, which wrote its `MicrosoftEdgeAutoLaunch` value to `Run` three times, a Windows Update check, and installing Chrome, which creates its own update tasks.

After each action, the matching Sysmon events were checked in the VM to confirm they had been recorded. The baseline was exported with the same method as the attack dataset, limited to event types 1 and 13, which the rules use, and uploaded to Splunk as index `sysmon_baseline`.

## 4. Data exploration

Before writing any rule, the dataset was explored to answer three questions: what Sysmon recorded, which events belong to the attack and which are noise, and which fields can be used in rules. All searches use the time range All time.

### 4.1 Event types

```
index=sysmon_lab | stats count by EventId | sort -count
```

| EventId | Meaning | Count |
|---|---|---|
| 11 | File created | 1541 |
| 1 | Process created | 1317 |
| 13 | Registry value set | 23 |
| 22 | DNS query | 3 |
| 4 | Sysmon service state changed | 3 |
| 255 | Sysmon error | 1 |

There are no network connection, process termination or process access events: the SwiftOnSecurity configuration filters them, and the VM had no network access. Registry events are logged only for selected keys, such as autostart locations.

### 4.2 Attack versus noise

Each event was assigned to a group based on the patterns found in the data:

| Group | Process events (1) | Registry events (13) | What it is |
|---|---|---|---|
| Attack, steps 2–5 | 116 | 1 | `wscript.exe` → `cmd.exe` → recon tools; 75 encoded `powershell.exe`; `reg.exe`; `schtasks.exe` |
| Emulation tooling | 1146 | 0 | `csc.exe` and `cvtres.exe` (912) compiling AtomicTestHarnesses helper code; Atomic Red Team wrappers and `HOSTNAME.EXE`/`whoami.exe` host checks |
| Manual checks | 1 | 0 | `schtasks /query` run by hand to confirm the task was created |
| Windows background | 54 | 22 | Updates, `taskhostw.exe`, `svchost.exe`, Security Center, and `sihost.exe` reacting to the new autostart entry |
| **Total** | **1317** | **23** | |

The attack is 116 of 1317 process events (8.8%) and 1 of 23 registry events. Each rule has to be specific enough to ignore the emulation tooling and Windows background activity.

### 4.3 Fields used for detection

```
index=sysmon_lab EventId=<id> | fieldsummary maxvals=3 | where count > 0 | table field count values
```

| Event | Field | Why it matters |
|---|---|---|
| 1 | `Image`, `OriginalFileName` | What was run. `OriginalFileName` stays correct if the file is renamed |
| 1 | `ParentImage` | Who started it; the basis of parent and child rules |
| 1 | `CommandLine` | Parameters such as `-EncodedCommand` or `/Create` |
| 13 | `TargetObject` | Which registry key was written |
| 13 | `Details` | Which value was written |

### 4.4 Findings that shape the rules

- **`wscript.exe` → `cmd.exe` appears only in the attack** (21 times), which makes it a strong basis for rule 01.
- **The encoded PowerShell runs were started by `WmiPrvSE.exe`,** because AtomicTestHarnesses launches them through WMI. In a real attack the parent would differ, so rule 02 must not depend on the parent process.
- **Almost every process ran with `High` integrity,** because the tests were started from an elevated window. A real attachment opened by a user would usually run with `Medium` integrity, so rules must not depend on the integrity level.
- **The registry write in step 5 was not recorded:** the configuration does not monitor `HKCU\SOFTWARE\ATOMIC-T1053.005`. Step 5 can only be detected through the `schtasks.exe` command line.
- **Registry events need a key filter:** 22 of 23 come from Windows itself, so rule 03 must look only at autostart keys.

## 5. Rule development

Each rule was written the same way:

1. Query the attack and baseline events for the step in Splunk.
2. Find what separates the attack from normal activity in the same fields.
3. Write the Sigma rule, run `sigma check` and convert it with `sigma convert -t splunk -p sysmon`.

| Rule | Step | Logic |
|---|---|---|
| [01](rules/01-wscript-spawns-shell/) medium | 2 | `wscript`/`cscript` starts a shell or a reconnaissance utility |
| [01](rules/01-wscript-spawns-shell/) high | 2 | the same, with reconnaissance commands in the command line |
| [02](rules/02-encoded-powershell/) | 3 | PowerShell with `-EncodedCommand` or any of its 15 abbreviations, any switch character |
| [03](rules/03-run-key-persistence/) | 4 | `Run`/`RunOnce` value that starts `wscript`/`cscript` or a file from `Downloads` |
| [04](rules/04-scheduled-task-encoded-payload/) | 5 | `schtasks /create` with `FromBase64String` or `IEX(` in the task command |

## 6. Validation and results

Each converted rule was run in Splunk against both datasets over all time.

| Rule | Attack (`sysmon_lab`) | Baseline (`sysmon_baseline`) |
|---|---|---|
| 01 medium | 21 of 21 | 1 (`admin.vbs`) |
| 01 high | 15 of 21 | 0 |
| 02 | 75 of 75 | 0 |
| 03 | 1 of 1 | 0 |
| 04 | 1 of 1 | 0 |

Tuning during validation:

- **Rule 01:** the `admin.vbs` false positive was not excluded, because `C:\Scripts` is writable by the user. The rule was split into medium and high instead.
- **Rule 02:** the first version returned 150. Half of the matches were the emulation tool itself, whose parameters start with `-Enco`. Listing all 15 spellings, each followed by a space, fixed it.
- **Rule 03:** the key path ends with a backslash (`\Run\`) so that `RunNotification` entries are not matched.
- **Rule 04:** `IEX` is matched as `IEX(`, because plain `IEX` also matches `msiexec` and temporary folder names.

Blind spots for each rule are listed in its README.
