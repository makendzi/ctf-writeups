# TShark Challenge I: Teamwork

## Overview

- **Platform:** TryHackMe
- **Category:** Network Traffic Analysis / Phishing Investigation
- **Evidence:** `teamwork.pcap`
- **Objective:** Identify a suspicious website, correlate network indicators with threat intelligence, and establish what information was submitted to the phishing page.

This investigation uses command-line packet analysis and passive OSINT to reconstruct an HTTP phishing incident without visiting the suspicious website.

## Tools Used

| Tool | Purpose |
| --- | --- |
| TShark | PCAP analysis, display filters and field extraction |
| VirusTotal | Domain reputation and historical URL metadata |
| Linux CLI (`awk`, `sort`, `uniq`) | Filtering, deduplication and counting |

## Investigation

### Initial triage — Identify suspicious DNS activity

I extracted DNS query names, removed empty lines and ranked them by frequency:

```bash
tshark -n -r teamwork.pcap -T fields -e dns.qry.name \
  | awk NF | sort | uniq -c | sort -nr
```

The suspicious hostname appeared 19 times in the extracted output. Its misleading PayPal-themed subdomains and unrelated registered domain made it a priority for investigation. VirusTotal provided additional reputation context, although its detection count alone was not sufficient to establish malicious activity.

![DNS query analysis and domain reputation](images/suspicious-domain-identification.png)

### Q1. What is the full URL of the malicious/suspicious domain address?

I filtered HTTP traffic associated with the suspicious hostname and extracted unique full request URLs:

```bash
tshark -r teamwork.pcap -Y 'http.host contains "timeseaways"' \
  -T fields -e http.request.full_uri | awk NF | sort -u
```

The results included the root URL and multiple resources associated with a login page. The root URL was used as the indicator for the next OSINT step.

**Answer (defanged):** `hxxp[://]www[.]paypal[.]com4uswebappsresetaccountrecovery[.]timeseaways[.]com/`

### Q2. When was the URL first submitted to VirusTotal?

I looked up the existing **URL report**, rather than the domain report, in VirusTotal and checked **Details → History → First Submission**.

The domain's WHOIS creation date is not the URL's first submission date. The latter is the timestamp required by this question.

![HTTP URL extraction and VirusTotal submission history](images/malicious-url-investigation.png)

**Answer:** `2017-04-17 22:52:53 UTC`

### Q3. Which known service was the domain trying to impersonate?

The hostname uses PayPal branding in its subdomains, while the actual registered domain is `timeseaways[.]com`. The HTTP request paths also reference login-related resources, supporting the phishing hypothesis.

**Answer:** `PayPal`

### Q4. What is the IP address of the malicious domain?

I extracted the source and destination IP addresses from HTTP requests associated with the suspicious hostname:

```bash
tshark -r teamwork.pcap -Y 'http.host contains "timeseaways"' \
  -T fields -e ip.src -e ip.dst | sort -u
```

| Role | IP address |
| --- | --- |
| Internal client | `192.168.1.100` |
| External HTTP destination | `184[.]154[.]127[.]226` |

![HTTP source and destination IP addresses](images/malicious-ip-identification.png)

**Answer (defanged):** `184[.]154[.]127[.]226`

This is the destination observed in the historical capture, not necessarily the domain's current DNS resolution.

### Q5. What is the email address that was used?

I inspected HTTP POST traffic in the provided capture, focusing on the login submission. The request to `/inc/login.php` contained a URL-encoded form with a `user` field.

```bash
tshark -r teamwork.pcap -Y 'http.request.method == "POST"' \
  -T fields -e frame.number -e http.host -e http.request.uri
```

The detailed packet view exposed the submitted email. This established that the client transmitted form data to the suspicious site. No live interaction with the site was necessary.

![HTTP POST investigation — sensitive form values should be redacted before publication](images/http-post-analysis.png)

**Answer (defanged, as shown in the lab):** `johnny5alive[at]gmail[.]com`

Passwords and other unnecessary form values are intentionally not reproduced in this writeup.

## Indicators of Compromise (IOCs)

| Type | Indicator | Context |
| --- | --- | --- |
| Hostname | `www[.]paypal[.]com4uswebappsresetaccountrecovery[.]timeseaways[.]com` | Suspected PayPal impersonation |
| Registered domain | `timeseaways[.]com` | Parent domain of the suspicious hostname; not proof that all its services are malicious |
| IPv4 | `184[.]154[.]127[.]226` | External destination observed in the capture |

The internal client address and submitted email are investigation artifacts, not attacker IOCs. Historical indicators should be revalidated and scoped before being used for blocking.

## Defensive Recommendations

- Search DNS, proxy and endpoint telemetry for the suspicious hostname and associated historical destination; correlate with timestamps and affected users.
- Investigate outbound HTTP form submissions to suspected phishing destinations, while minimizing exposure of sensitive user data.
- If a real user submitted credentials, coordinate password reset, session revocation and account activity review with the affected service or identity team.
- Consider blocking the confirmed phishing URL or hostname after validation; avoid blanket blocking of a shared IP or parent domain without assessing impact.

## What I Learned

- How to use TShark display filters and field extraction to investigate a PCAP without a graphical interface.
- How to rank DNS query names and correlate HTTP hostnames, URLs and destination IP addresses.
- How to distinguish a URL's first submission in VirusTotal from a domain's WHOIS registration date.
- How HTTP POST evidence can help establish potential credential exposure during a phishing investigation.
- Why historical IOCs, reputation scores and observed network behavior must be interpreted together.

## References

- [TryHackMe — TShark Challenge I: Teamwork](https://tryhackme.com/room/tsharkchallengesone)
- [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Wireshark HTTP display filter reference](https://www.wireshark.org/docs/dfref/h/http.html)
- [VirusTotal](https://www.virustotal.com/)

> This writeup is based on the provided training PCAP investigation screenshots and challenge answers. No live interaction with the suspicious website is required.
