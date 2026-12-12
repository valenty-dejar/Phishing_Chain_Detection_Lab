# Phishing Chain Detection Lab

Detection engineering project: a composite phishing intrusion is emulated step by step in an isolated Windows lab, and each step is covered by a Sigma detection rule that is validated against real Sysmon telemetry and tuned for false positives.

This project continues [Phishing Email Analyzer](https://github.com/valenty-dejar/Identifying_Phishing_Emails). The analyzer inspects a suspicious email before it is opened. This lab covers what happens on the endpoint if the attachment is opened anyway.

## Attack scenario

A composite scenario built from real-world techniques. It is not a reproduction of a single threat actor.

1. A user receives a phishing email with an attachment named `invoice.pdf.js`. With file extensions hidden, it looks like a PDF.
2. The user opens it. `wscript.exe` runs the JavaScript, which performs host reconnaissance (`ipconfig`, `net`, `systeminfo`, `tasklist`, `netstat`, `tracert`). This step is based on the behavior of the Kopiluwak JavaScript trojan.
3. The attacker runs PowerShell with a Base64-encoded command to hide its content.
4. The attacker establishes persistence by adding the script to the `HKCU\...\CurrentVersion\Run` registry key.
5. The attacker adds a second persistence mechanism: a daily scheduled task that reads a Base64-encoded command from the registry and executes it with PowerShell. This step is based on a persistence technique used by Qakbot.

## Attack chain and detections

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 320, "nodeSpacing": 60, "rankSpacing": 50}}}%%
flowchart TB
    subgraph S1["Initial Access"]
        direction LR
        A1["<b>Phishing email</b><br/>invoice.pdf.js attachment<br/><small>T1566.001 · T1036.007</small>"] -.-> D1["<b>Phishing Email Analyzer</b><br/>double extension check"]
    end
    subgraph S2["Execution · Discovery"]
        direction LR
        A2["<b>Script execution and recon</b><br/>wscript.exe runs JavaScript<br/><small>T1059.007</small>"] -.-> D2["<b>Rule 01</b><br/>wscript spawns shell or recon tools<br/><small>Sysmon Event ID 1</small>"]
    end
    subgraph S3["Execution · Stealth"]
        direction LR
        A3["<b>Encoded PowerShell</b><br/>‑EncodedCommand, 75 variants<br/><small>T1059.001 · T1027.010</small>"] -.-> D3["<b>Rule 02</b><br/>encoded command parameter<br/><small>Sysmon Event ID 1</small>"]
    end
    subgraph S4["Persistence"]
        direction LR
        A4["<b>Registry Run key</b><br/>HKCU\...\CurrentVersion\Run<br/><small>T1547.001</small>"] -.-> D4["<b>Rule 03</b><br/>Run key starts script host<br/>or file from Downloads<br/><small>Sysmon Event ID 13</small>"]
    end
    subgraph S5["Persistence"]
        direction LR
        A5["<b>Scheduled task, Qakbot-style</b><br/>Base64 command stored in registry<br/><small>T1053.005</small>"] -.-> D5["<b>Rule 04</b><br/>schtasks creates task<br/>with Base64 decoding and IEX<br/><small>Sysmon Event ID 1</small>"]
    end

    S1 ==> S2 ==> S3 ==> S4 ==> S5

    classDef attack fill:#FAECE7,stroke:#D85A30,stroke-width:1px,color:#4A1B0C
    classDef detect fill:#E1F5EE,stroke:#0F6E56,stroke-width:1px,color:#04342C
    classDef analyzer fill:#EEEDFE,stroke:#534AB7,stroke-width:1px,color:#26215C
    class A1,A2,A3,A4,A5 attack
    class D2,D3,D4,D5 detect
    class D1 analyzer
    style S1 fill:none,stroke:#B4B2A9,stroke-dasharray:4 4
    style S2 fill:none,stroke:#B4B2A9,stroke-dasharray:4 4
    style S3 fill:none,stroke:#B4B2A9,stroke-dasharray:4 4
    style S4 fill:none,stroke:#B4B2A9,stroke-dasharray:4 4
    style S5 fill:none,stroke:#B4B2A9,stroke-dasharray:4 4
```

Orange: attack steps. Green: Sigma rules in this repository. Purple: [Phishing Email Analyzer](https://github.com/valenty-dejar/Identifying_Phishing_Emails). Dotted arrows show which detection covers each step.

## Methodology

1. **Emulate.** Run each attack step in the isolated VM and collect all Sysmon events.
2. **Verify telemetry.** Confirm that every step is visible in the logs before writing any rule. For example, all 75 `-EncodedCommand` variants were checked to be recorded.
3. **Write rules from real data.** Build each Sigma rule from the fields observed in the logs, not from assumptions about how the attack should look.
4. **Validate.** Convert the rule to SPL and confirm it fires on the attack dataset in Splunk.
5. **Tune.** Run the rule against logs of normal VM activity, measure false positives and tune the rule.
6. **Document.** Record results, tuning decisions, and blind spots for each rule.

The full process with data and results is described in [lab-walkthrough.md](lab-walkthrough.md). The Sigma rules and a README for each are in [rules/](rules/).

## Techniques and emulation

| Step | Technique | Atomic test | Test GUID | Main telemetry |
|---|---|---|---|---|
| 2 | T1059.007 JavaScript | #3 Turla Kopiluwak Windows Enumeration | `e65e6772-bfd3-4f25-934b-861d5caa34db` | Sysmon 1, process creation |
| 3 | T1059.001 PowerShell | #15 ATHPowerShellCommandLineParameter -EncodedCommand parameter variations | `86a43bad-12e3-4e85-b97c-4d5cf25b95c3` | Sysmon 1, process creation |
| 4 | T1547.001 Registry Run Keys | #1 Reg Key Run | `e55be3fd-3521-4610-9d1a-e210e42dcf05` | Sysmon 13, registry value set |
| 5 | T1053.005 Scheduled Task | #7 Scheduled Task Executing Base64 Encoded Commands From Registry | `e895677d-4f06-49ab-91b6-ae3742d0a2ba` | Sysmon 1, process creation |

The Atomic Red Team tests are independent of each other. The chain is reproduced by running them in attack order, so the steps are not linked as parent and child processes in the logs.

## Lab environment

| Component | Details |
|---|---|
| Virtual machine | Windows 11 ARM64, local account, UTM |
| Telemetry | Sysmon v15.22 (`Sysmon64a.exe`) with [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) |
| Emulation | [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam), [AtomicTestHarnesses](https://github.com/redcanaryco/AtomicTestHarnesses) |
| Rule validation | Splunk Enterprise outside the VM; Sigma rules converted to SPL with [sigma-cli](https://github.com/SigmaHQ/sigma-cli) |

Isolation during tests: host-only networking, clipboard sharing disabled, no shared folders while tests run, no USB passthrough, clean VM snapshot taken before testing.

Logs are transferred offline. After each test run, Sysmon events are exported from the VM to a JSON file and ingested into Splunk. No log forwarder runs in the VM and there is no permanent connection to the analysis machine. The only channel is a single controlled file copy after testing: a dedicated empty shared folder is connected for the transfer and disconnected right after it.
