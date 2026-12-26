# Volt Typhoon — TryHackMe Walkthrough

## Overview

**Category:** Threat Hunting / Incident Investigation  
**Platform:** TryHackMe  
**Tools:** Splunk (SPL), CyberChef

The challenge simulates a suspected intrusion associated with Volt Typhoon. The objective is to reconstruct suspicious activity from ADSelfService Plus, WMIC and PowerShell logs, starting with an account takeover and following the evidence through discovery, credential access, collection and defense evasion.

This is an investigation of a training dataset, not an attribution assessment of a real-world incident. Commands quoted as answers are historical lab artifacts, not instructions to execute them.

## Investigation Setup

I started with the ADSelfService Plus logs and then pivoted to the compromised account, source IP address and relevant command-line activity.

| Log source | What it provides |
| --- | --- |
| `adss.log` | Account management and password-change activity |
| `wmicupdated0221.log` | WMIC commands, remote hosts and execution status |
| `pshell.log` | PowerShell pipeline execution details (Event ID 800) |

Set the Splunk time picker to include **March 24–29, 2024**. The searches below are simplified from the investigation screenshots; the date range is handled by the time picker instead of repeating `earliest` and `latest` in every query. Sort events chronologically with `sort +_time` and inspect the original event for the full command line. In this dataset, the Splunk `host` field is `volthunter`; the affected server names may appear in the raw event instead.

## Question 1 — Password Change

**At what time (ISO 8601 format) was Dean's password changed and the account taken over?**

```spl
source="/home/volthunter/logfiles/adss.log" username="dean-admin" ip_address=192.168* action_name="Password Change"
| sort +_time
```

The search returned two password-change events. I selected the one marked `completed`, rather than the later failed attempt. The raw log records source IP `192.168.1.134` and the timestamp requested by the challenge.

![Completed password-change event](images/initial-password-change.png)

**Answer:** `2024-03-24T11:10:22`

## Question 2 — New Administrator Account

**What is the name of the new administrator account created shortly after Dean's account was compromised?**

I used the source IP from the first finding to investigate related account activity.

```spl
ip_address="192.168.1.134"
| sort +_time
```

The ADSelfService Plus events show enrollment of `voltyp-admin`. Enrollment alone is not proof of account creation, so I pivoted to the WMIC logs for `dean-admin`.

```spl
source="/home/volthunter/logfiles/wmicupdated0221.log" username="dean-admin"
| sort +_time
```

The WMIC record at `2024-03-24T11:11:12` reports successful execution of an account-creation command containing the same username. The account password is not needed to answer the question.

![Suspicious account enrollment](images/suspicious-account-enrollment.png)

![WMIC account creation](images/wmic-account-creation.png)

**Answer:** `voltyp-admin`

## Question 3 — Remote Drive Discovery

**What command did the attacker run to obtain information about local drives on server01 and server02?**

```spl
sourcetype=wmic username="dean-admin" "logicaldisk"
| sort +_time
```

I reviewed the disk-related commands and selected the event referencing both servers. It requests drive captions, file systems, free space, sizes and volume names.

![Remote logical disk discovery](images/remote-drive-discovery.png)

**Answer:**

```text
wmic /node:server01, server02 logicaldisk get caption, filesystem, freespace, size, volumename
```

## Question 4 — AD Database Archive

**What password did the attacker set on the archive containing the copied AD database?**

```spl
source="/home/volthunter/logfiles/wmicupdated0221.log" username="dean-admin" *Temp*
| sort +_time
```

The results show activity involving `ntdsutil.exe`, `temp.dit`, a transfer to `webserver-01` and creation of a 7-Zip archive named `cisco-up.7z`. I inspected the archive command and identified the value following its password argument.

![AD database archive creation](images/ntds-archive-creation.png)

**Answer:** `d5ag0nm@5t3r`

## Question 5 — Web Shell Location

**In which directory was the web shell placed?**

To locate the file, I examined PowerShell file-copy activity involving ASPX files and the destination server.

```spl
sourcetype=powershell "copy" *server-02*
| sort +_time
```

The later copy event identifies `C:\Windows\Temp\iisstart.aspx` as the source file. This supports the directory in the accepted challenge answer, although my retained evidence does not show the original Base64-based creation of the web shell itself.

![Web shell source path and later copy](images/webshell-copy.png)

**Answer:** `C:\Windows\Temp\`

## Question 6 — RDP History Cleanup

**What PowerShell cmdlet did the attacker use to remove the Most Recently Used (MRU) record?**

```spl
source="/home/volthunter/logfiles/pshell.log" *remove*
| sort +_time
```

The results include a PowerShell Event ID 800 record referencing `MRU0` and `Remove-ItemProperty`. Unlike `Remove-Item`, this cmdlet removes a property of an item, such as a registry value. The record is consistent with the RDP-history cleanup described by the challenge.

![PowerShell MRU cleanup evidence](images/rdp-history-cleanup.png)

**Answer:** `Remove-ItemProperty`

## Question 7 — Archive Renaming

**What was the new filename, including its extension, after the attacker renamed the archive?**

```spl
*7z*
| sort +_time
```

I followed the archive-related WMIC events and found the rename operation referencing `cisco-up.7z`. The new extension was `.gif`, which disguises the archive's apparent file type. Renaming a file does not convert its contents to an image.

![Archive rename operation](images/archive-renaming.png)

**Answer:** `cl64.gif`

## Question 8 — Virtualization Discovery

**Under what registry path did the attacker check for evidence of a virtualized environment?**

```spl
*hklm*
| sort +_time
```

I reviewed the registry-related PowerShell activity and found a `Get-ItemProperty` command querying a system registry path and looking for properties matching `Virtual`. The path is visible in the command-line field.

![Virtualization-related registry query](images/virtualization-discovery.png)

**Answer:** `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control`

## Question 9 — Credential-Related Registry Discovery

**What three pieces of software did the attacker investigate using `reg query`?**

```spl
"reg query"
| sort +_time
```

The PowerShell logs reveal registry queries related to OpenSSH, PuTTY and RealVNC. These applications can contain configuration or authentication-related information. The queries indicate discovery activity, not proof that usable credentials were recovered.

![Registry discovery targeting three applications](images/credential-registry-discovery.png)

**Answer:** `OpenSSH, putty, realvnc`

## Question 10 — Encoded Mimikatz Command

**What was the full decoded command used by the attacker to download and run Mimikatz?**

```spl
sourcetype=powershell "hidden"
| sort +_time
```

The search returned a PowerShell pipeline event containing a long encoded argument and a hidden-window flag. I extracted the encoded text from the log and used CyberChef's **From Base64** operation to inspect it without executing it.

![Encoded PowerShell command](images/encoded-powershell-command.png)

The decoded text references a Mimikatz download, a local executable path and processing of an LSASS minidump. This demonstrates the intent of the recorded command, but the decoding alone does not establish that the credential-access attempt succeeded.

![Decoded command in CyberChef](images/decoded-mimikatz-command.png)

**Answer:** See the full decoded command in the screenshot above (recorded malware-related command, not executed as part of this walkthrough). The key artifacts are `mimikatz.exe`, `C:\Temp\db2\mimikatz.exe` and `lsass.dmp`.

## Question 11 — Windows Security Log Enumeration

**What Windows Event IDs did the attacker search for using `wevtutil`?**

```spl
sourcetype=powershell "wevtutil"
| sort +_time
```

I inspected the event IDs inside the recorded query arguments. These are the Windows Security event types being searched for, not the Event ID 800 of the PowerShell log containing the commands.

![Successful-logon event query](images/security-log-enumeration.png)

![Additional authentication-event queries](images/authentication-event-discovery.png)

| Event ID | Meaning |
| --- | --- |
| 4624 | Successful account logon |
| 4625 | Failed account logon |
| 4769 | Kerberos service ticket requested |

**Answer:** `4624 4625 4769`

## Question 12 — Web Shell Copy

**What was the name of the new web shell copied to server-02?**

```spl
sourcetype=powershell "copy" *server-02*
| sort +_time
```

The PowerShell event records a `Copy-Item` operation from `C:\Windows\Temp\iisstart.aspx` to the administrative share on `server-02`. The destination filename is `AuditReport.jspx`.

![Web shell copy to server-02](images/webshell-copy.png)

The command is consistent with lateral movement and staging a web shell; it does not independently establish that the destination web shell was accessed or executed.

**Answer:** `AuditReport.jspx`

## Question 13 — Financial Data Collection

**Which three financial files did the attacker make copies of using PowerShell?**

```spl
sourcetype=powershell "copy" *finance*
| sort +_time
```

The search returned three relevant events. The `Copy-Item` commands reference files in `C:\ProgramData\FinanceBackup` and corresponding destinations under `C:\Windows\Temp\faudit`.

![Financial data collection](images/financial-data-collection.png)

![Additional financial file staging](images/financial-file-staging.png)

These events document collection and staging activity, not proof that the files left the organization.

**Answer:** `2022.csv 2023.csv 2024.csv`

## Question 14 — Netsh Port Proxy

**What connect address and port did the attacker use when configuring the proxy for C2 communications?**

```spl
"netsh"
| sort +_time
```

I reviewed the `netsh` results for port-proxy configuration rather than ordinary firewall enumeration. The relevant command contains `connectaddress` and `connectport`; these values identify the configured forwarding destination, not the listening endpoint.

![Netsh port proxy configuration](images/netsh-portproxy.png)

**Answer:** `10.2.30.1 8443`

The configuration is consistent with the proxy behavior described by the challenge, although network traffic would be needed to confirm actual C2 communication.

## Question 15 — Event Log Clearing

**What four types of Windows event logs did the attacker attempt to clear?**

```spl
sourcetype=powershell "wevtutil"
| sort +_time
```

I revisited the earlier `wevtutil` results and distinguished the log-query operations from the clearing operation. The highlighted PowerShell command references four event-log channels.

![Event-log clearing command](images/event-log-clearing.png)

The recorded command indicates an attempt to remove evidence. It does not confirm that all four channels were successfully cleared.

**Answer:** `Application Security Setup System`

## What I Learned

- Pivot from an account-management event to associated IP addresses, accounts and command-line logs.
- Use chronological SPL searches to correlate activity across multiple log sources.
- Distinguish legitimate administration from suspicious use of native Windows tools such as WMIC, PowerShell, `netsh` and `wevtutil`.
- Decode suspicious Base64 data safely and identify relevant artifacts without executing the payload.
- Separate evidence of attempted actions from proof of successful execution, credential theft or exfiltration.

## Lab Source

TryHackMe — **Volt Typhoon**. All evidence and answers in this walkthrough refer to the training environment. The SPL examples are adapted from the investigation screenshots and have not been independently rerun.
