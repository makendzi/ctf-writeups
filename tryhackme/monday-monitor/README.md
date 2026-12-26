# Monday Monitor — TryHackMe Walkthrough

**Category:** Wazuh for SOC and GRC  
**Learning path:** SOC Level 2  
**Environment:** Wazuh Dashboard (Discover)

## Overview

Monday Monitor is a defensive security challenge focused on investigating suspicious endpoint activity at SwiftSpend. The objective is to identify evidence of a PowerShell download, scheduled task persistence, account manipulation, credential access, and data exfiltration using Windows telemetry collected by Wazuh.

## Tools Used

- **Wazuh Dashboard** — searching and investigating endpoint alerts with DQL (Dashboards Query Language).
- **Sysmon telemetry** — examining process creation events and command-line arguments.
- **CyberChef** — decoding Base64-encoded data.

> Spoiler warning: this walkthrough contains the challenge answers. All findings relate to the supplied training environment. The commands shown in the search results are evidence to inspect, not instructions to execute.

## Investigation Setup

I used the `wazuh-alerts-*` index pattern in Discover and focused on the `Windows_SwiftSpend2` endpoint. The screenshots use a time range from April 29, 2024, 00:00 to April 30, 2024, 00:00, as displayed in the dashboard.

The most useful fields for this investigation were:

| Field | Purpose |
| --- | --- |
| `agent.name` | Identify the monitored endpoint. |
| `data.win.system.eventID` | Identify the Windows event type. |
| `data.win.eventdata.commandLine` | Inspect process arguments. |
| `data.win.eventdata.parentCommandLine` | Understand the parent process context. |
| `data.win.eventdata.originalFileName` | Identify the original executable name. |

---

## Question 1 — Downloaded File

**Initial access was established using a downloaded file via PowerShell. What is the file name downloaded from the external IP address?**

I started by searching for the affected workstation and narrowed the results to PowerShell activity involving `Invoke-WebRequest`, a common PowerShell cmdlet for downloading files.

**DQL:**

```text
Windows_SwiftSpend2 and powershell and Invoke-WebRequest
```

The search returned four hits. Inspecting the command-line arguments revealed a reference to a macro-enabled Excel workbook in the download request.

![PowerShell download command in Wazuh](images/powershell-file-download.png)

**Answer:** `SwiftSpend_Financial_Expenses.xlsm`

## Question 2 — Scheduled Task Name

**What is the name of the scheduled task, created soon after the infection?**

I searched for `schtasks.exe` activity on the same endpoint. This Windows utility can be used to create and manage scheduled tasks, making its command-line arguments useful for investigating persistence.

**DQL:**

```text
Windows_SwiftSpend2 and schtasks.exe
```

The search returned four hits. An expanded event contained a task-creation command. The `/TN` argument identified the task name as `ATOM`.

![Scheduled task creation command](images/scheduled-task-creation.png)

**Answer:** `ATOM`

## Question 3 — Scheduled Task Execution Time

**What time is the scheduled task meant to run daily (e.g., 15:30)?**

I inspected the same command line from Question 2. The `/SC DAILY` argument specifies a daily schedule, while `/ST` specifies the configured start time.

![Daily schedule and configured start time](images/scheduled-task-creation.png)

**Answer:** `12:34`

This is the scheduled start time, not necessarily the time at which the task was created or actually executed.

## Question 4 — Encoded Scheduled Task Payload

**What command was encoded inside the scheduled task's payload?**

The previous event contained a Base64-encoded value associated with the registry key `HKCU\SOFTWARE\ATOM`. The scheduled task's command line referenced that value and included `FromBase64String`, indicating that the stored data would be decoded.

I copied the encoded string into CyberChef and used the **From Base64** operation to recover the original text without executing it.

![Decoded Base64 payload in CyberChef](images/decoded-task-payload.png)

**Answer:** `ping www.youarevulnerable.thm`

Base64 is an encoding mechanism, not encryption. Decoding the string revealed the intended command, but does not prove that the command subsequently ran.

## Question 5 — Account Password

**What password was set for the newly-created user account?**

I searched for `net` commands on the affected workstation to investigate local account and group changes.

**DQL:**

```text
net and Windows_SwiftSpend2
```

The search returned 34 hits. The Sysmon process creation events showed commands targeting the built-in Guest account, including activation, a password change and a request to add the account to the local Administrators group. The password was visible directly in the command-line arguments.

![Guest account modification in Wazuh](images/guest-account-modification.png)

**Answer:** `I_AM_M0NIT0R1NG`

Although the question refers to a newly-created account, the captured evidence shows modification of the existing Guest account rather than creation of a new one. The password above is a challenge-specific lab value.

## Question 6 — Credential Dumping Executable

**What is the name of the .exe that was used to dump credentials?**

I returned to the broader PowerShell activity on the workstation.

**DQL:**

```text
Windows_SwiftSpend2 and powershell
```

The search returned 49 hits. Reviewing the command-line entries around 14:12 revealed PowerShell checks for credential-dumping binaries. One of the entries referenced `memotech.exe` under an Atomic Red Team directory for `T1003.001` (LSASS Memory).

![Credential dumping executable referenced in PowerShell activity](images/credential-dumping.png)

**Answer:** `memotech.exe`

The screenshot identifies the executable in a prerequisite path check (`Test-Path`). It does not independently demonstrate successful credential dumping or reveal any recovered credentials.

## Question 7 — Exfiltrated Data

**Data was exfiltrated from the host. What was the flag included in the data?**

Using the same PowerShell search from Question 6, I inspected later events for suspicious outbound activity. A command at approximately 14:56:42 contained a data string and an `Invoke-RestMethod` HTTP POST request directed at the Pastebin API.

The challenge flag was embedded directly in the data string, so it could be recovered from the command-line telemetry without contacting the external service.

![Exfiltration-related PowerShell activity](images/data-exfiltration.png)

**Answer:** `THM{M0N1T0R_1$_1N_3FF3CT}`

The command provides evidence of an attempted data transfer. The screenshot does not establish that the remote service received the data successfully. Any API key visible in the original evidence should be redacted before public distribution.

---

## What I Learned

- Investigating Windows endpoint activity in Wazuh Discover using DQL.
- Using process command lines and parent process context to follow suspicious activity.
- Identifying scheduled task persistence and registry-backed encoded payloads.
- Decoding Base64 safely without executing the recovered command.
- Recognizing local account manipulation, credential access indicators and exfiltration attempts.
- Distinguishing an observed command or prerequisite check from a confirmed successful attack outcome.
