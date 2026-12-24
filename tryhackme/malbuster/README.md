# MalBuster — TryHackMe Walkthrough

**Category:** Static Malware Analysis  
**Learning path:** SOC Level 2  
**Environment:** FLARE VM (Windows)

## Overview

MalBuster is a challenge focused on the static analysis of four unknown malware samples (`malbuster_1` through `malbuster_4`). The objective is to identify their properties, threat labels, imported functions, potential capabilities and embedded strings without executing the samples.

## Tools Used

- **PEStudio** — PE headers, hashes, imports and version information.
- **VirusTotal** — threat labels and antivirus signatures.
- **abuse.ch (URLhaus and MalwareBazaar)** — malware identification using file hashes.
- **Ghidra** — inspection of imported functions.
- **capa** — capability detection and MITRE ATT&CK mapping.
- **Strings and PowerShell** — extraction and filtering of readable strings.

The following walkthrough contains spoilers. All analysis was performed on the supplied lab samples. External reputation results reflect the captured reports and may change over time.

---

## Question 1 — Binary Architecture

**Based on the architecture of the binary, is `malbuster_1` a 32-bit or a 64-bit application?**

I opened `malbuster_1` in PEStudio and checked the `cpu` property in the main file information panel. The PE metadata identified the sample as a 32-bit executable.

![PEStudio architecture and file hashes](images/malbuster-1-pe-information.png)

**Answer:** `32-bit`

## Question 2 — MD5 Hash

**What is the MD5 hash of `malbuster_1`?**

The main PEStudio panel also displays the MD5, SHA-1 and SHA-256 hashes of the sample. I copied the MD5 value from the same panel used in Question 1.

![MD5 hash in PEStudio](images/malbuster-1-pe-information.png)

**Answer:** `4348da65e4aeae6472c7f97d6dd8ad8f`

## Question 3 — Popular Threat Label

**Using the hash, what is the popular threat label of `malbuster_1` according to VirusTotal?**

I looked up the sample by its hash on VirusTotal and opened the **Detection** tab. The **Popular threat label** field identified the sample with a Zbot-related label.

![VirusTotal popular threat label](images/malbuster-1-virustotal.png)

**Answer:** `trojan.zbot/smrl`

## Question 4 — Avira Malware Signature

**Based on VirusTotal detection, what is the malware signature of `malbuster_2` according to Avira?**

I searched for the hash of `malbuster_2` on VirusTotal and located **Avira (no cloud)** in the security vendors' analysis table. The requested value is the vendor-specific detection name, not the overall threat label.

![Avira detection result](images/malbuster-2-avira-signature.png)

**Answer:** `HEUR/AGEN.1306860`

## Question 5 — _CorExeMain Import

**`malbuster_2` imports the function `_CorExeMain`. From which DLL file does it import this function?**

I opened the **functions** section in PEStudio and located `_CorExeMain`. The corresponding library column identified `mscoree.dll`, which provides the entry point used to initialize managed .NET applications.

![CorExeMain import and associated library](images/malbuster-2-corexemain.png)

**Answer:** `mscoree.dll`

## Question 6 — Original Filename

**Based on the VS_VERSION_INFO header, what is the original name of `malbuster_2`?**

I navigated to the **version** section in PEStudio and inspected the `OriginalFilename` property. This is the name declared in the PE version resource, which can differ from the current filename and is not necessarily trustworthy.

![Original filename in PE version information](images/malbuster-2-original-filename.png)

**Answer:** `7JYpE.exe`

## Question 7 — Malware Signature of malbuster_3

**Using the hash of `malbuster_3`, what is its malware signature based on abuse.ch?**

I used the sample's hash to locate its associated record on abuse.ch. The URLhaus payload information identified the malware under the **Signature** field.

![TrickBot signature in URLhaus](images/malbuster-3-trickbot.png)

**Answer:** `TrickBot`

## Question 8 — Malware Signature of malbuster_4

**Using the hash of `malbuster_4`, what is its malware signature based on abuse.ch?**

I searched for the hash of `malbuster_4` in MalwareBazaar and checked the **Signature** field in the sample information. The record identified the malware as Zloader.

![Zloader signature in MalwareBazaar](images/malbuster-4-zloader.png)

**Answer:** `Zloader`

## Question 9 — DOS Stub Message

**What is the message found in the DOS_STUB of `malbuster_4`?**

I used Strings to extract readable text from the sample and filtered the output for `DOS` in PowerShell:

```powershell
cd C:\Users\Administrator\Desktop\Samples
strings -n 10 .\malbuster_4 | Select-String "DOS"
```

The output contained a modified DOS stub message rather than the standard Windows PE message. The leading exclamation mark is part of the challenge's accepted answer.

![DOS stub message extracted with Strings](images/malbuster-4-dos-stub.png)

**Answer:** `!This Salfram cannot be run in DOS mode.`

## Question 10 — ShellExecuteA Import

**`malbuster_4` imports the function `ShellExecuteA`. From which DLL file does it import this function?**

I imported the sample into Ghidra, opened **Symbol Tree → Imports**, and searched for `ShellExecuteA`. The function was listed under `SHELL32.DLL`. This API can open files or launch applications through the Windows shell.

![ShellExecuteA in Ghidra's import tree](images/malbuster-4-shellexecute.png)

**Answer:** `shell32.dll`

## Question 11 — Anti-VM Instructions

**Using capa, how many anti-VM instructions were identified in `malbuster_1`?**

I analyzed the sample with capa from the FLARE VM desktop:

```powershell
.\capa.exe .\Samples\malbuster_1
```

The output identified an anti-VM capability under `anti-analysis/anti-vm/vm-detection` and mapped system checks to `T1497.001`.

![Anti-VM capability identified by capa](images/malbuster-1-anti-vm.png)

**Answer:** `3`

> Evidence note: The screenshot establishes the anti-VM capability, while the count of three comes from the completed challenge answers. The three RC4 matches shown in the screenshot are unrelated to the anti-VM count. A verbose capa report (`-vv`) can be used to inspect individual rule matches.

## Question 12 — Keylogging

**Using capa, which binary can log keystrokes?**

I inspected capa's results for the samples. The report for `malbuster_3` contained the ATT&CK technique **Input Capture: Keylogging (T1056.001)**, indicating potential keylogging functionality.

```powershell
.\capa.exe .\Samples\malbuster_3
```

![Keylogging capability identified by capa](images/malbuster-3-keylogging.png)

**Answer:** `malbuster_3`

## Question 13 — Discovery Technique

**Using capa, what is the MITRE ID of the DISCOVERY technique used by `malbuster_4`?**

I analyzed `malbuster_4` with capa and inspected the ATT&CK table. Under the Discovery tactic, the report listed **File and Directory Discovery (T1083)**.

```powershell
.\capa.exe .\Samples\malbuster_4
```

![Discovery technique in capa ATT&CK results](images/malbuster-4-discovery.png)

**Answer:** `T1083`

## Question 14 — GodMode String

**Which binary contains the string `GodMode`?**

I searched the extracted strings for `GodMode`. The output for `malbuster_2` contained `get_GodMode` and `set_GodMode`.

```powershell
strings -n 10 .\Samples\malbuster_2 | Select-String "GodMode"
```

![GodMode strings in malbuster_2](images/malbuster-2-godmode.png)

**Answer:** `malbuster_2`

## Question 15 — Mozilla User-Agent

**Which binary contains the string `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)`?**

I extracted strings from `malbuster_1` and filtered for the Mozilla User-Agent prefix. The output contained the complete requested string.

```powershell
strings -n 10 .\Samples\malbuster_1 | Select-String "Mozilla/4.0"
```

![Mozilla User-Agent found in malbuster_1](images/malbuster-1-user-agent.png)

**Answer:** `malbuster_1`

---

## What I Learned

This challenge provided practical experience in extracting PE metadata, identifying malware through hash-based threat intelligence, inspecting imports, mapping capabilities to MITRE ATT&CK, and searching for embedded strings.

Static analysis can reveal potential functionality, but an imported API, a string, or a capa rule match does not by itself prove that the corresponding behavior occurred at runtime.

## Lab Source

- TryHackMe — MalBuster (SOC Level 2, Static Malware Analysis)
