# Masterminds - Network Traffic Investigation

## Overview

**Platform:** TryHackMe  
**Room:** [Masterminds](https://tryhackme.com/room/masterminds)  
**Category:** Network Forensics / Threat Hunting  
**Objective:** Investigate three separate malware infections using packet captures, identify compromised hosts and suspicious network activity, and correlate the findings with threat intelligence.

This write-up documents the investigation process, relevant queries, evidence and answers for each capture. All analysis is based on the supplied laboratory data; no live malicious infrastructure was contacted.

## Tools Used

| Tool | Purpose |
| --- | --- |
| Brim | PCAP investigation and Zed queries |
| Zeek | Connection, HTTP and DNS metadata |
| Suricata | Network IDS alerts |
| VirusTotal | Passive IOC reputation and malware research |
| URLhaus / ThreatFox | Threat intelligence references for further attribution |

## Investigation Summary

| Capture | Compromised host | Malware family (room answer) |
| --- | --- | --- |
| `Infection1.pcap` | `192.168.75.249` | Emotet |
| `Infection2.pcap` | `192.168.75.146` | RedLine Stealer |
| `Infection3.pcapng` | `192.168.75.232` | Phorpiex |

The family names are the accepted challenge results, not independent reverse-engineering conclusions. Queries below are written for the Brim/Zed interface used in the lab; some are simplified versions of the queries shown in the screenshots. Domain names are defanged in the answers and IOC table, but kept literal inside local log filters.

---

## Infection 1 - Emotet

### Q1. What is the victim's IP address?

**Investigation:** Review unique source and destination IP pairs from the Zeek connection records. The host `192.168.75.249` communicates with several external destinations. The subsequent HTTP evidence supports identifying it as the victim.

```zed
_path == "conn" | cut id.orig_h, id.resp_h | sort | uniq
```

![Infection 1 host identification](images/infection1-host-identification.png)

**Answer:** `192.168.75.249`

### Q2. Which two suspicious domains returned HTTP 404 responses?

**Investigation:** Filter HTTP records by status code `404` and inspect the requested hosts. The status code indicates that the requested resource was not found; it does not by itself establish malicious activity.

```zed
_path == "http" | status_code == 404
| cut ts, id.orig_h, id.resp_h, host, uri, status_code
```

![HTTP 404 responses](images/infection1-http-404.png)

**Answer:** `cambiasuhistoria[.]growlab[.]es`, `www[.]letscompareonline[.]com`

### Q3. Which domain and destination IP returned an HTTP response body of 1,309 bytes?

**Investigation:** Combine HTTP status and response-body length to isolate the relevant transaction.

```zed
_path == "http" | status_code == 200 and response_body_len == 1309
| cut host, id.resp_h, response_body_len
```

![Matching HTTP response](images/infection1-http-response.png)

**Answer:** `ww25[.]gocphongthe[.]com`, `199.59.242.153`

### Q4. How many unique DNS requests were made to the specified domain, including the uppercase variant?

**Investigation:** Search for both observed spellings and deduplicate matching records before counting them. This counts distinct log records, rather than distinct domain names.

```zed
_path == "dns" | query == "cab.mykfn.com" or query == "CAB.MYKFN.COM"
| sort | uniq | count()
```

![DNS query count](images/infection1-dns-query-count.png)

**Answer:** `7`

### Q5. What URI did the victim request on the specified domain?

**Investigation:** Filter HTTP records by the known host and inspect the `uri` field.

```zed
_path == "http" | host == "bhaktivrind.com"
| cut host, uri
```

![Suspicious HTTP URI](images/infection1-suspicious-uri.png)

**Answer:** `/cgi-bin/JBbb8/`

### Q6. What were the malicious server IP and downloaded executable name?

**Investigation:** Review HTTP transactions and identify the request for an executable. Correlate the URI with the destination IP. An executable request is an indicator of a possible download; response metadata or file records would establish whether the transfer completed.

```zed
_path == "http" | cut ts, id.orig_h, id.resp_h, method, host, uri
```

![Executable request](images/infection1-malware-download.png)

**Answer:** `185.239.243.112`, `catzx.exe`

### Q7. Which malware family is associated with the activity?

**Investigation:** Use passive threat intelligence to research the domains identified in Q2. VirusTotal reputation data can support attribution, but a detection score or a community comment alone does not establish a malware family. The challenge accepted the following family name.

**Answer:** `Emotet`

**Assessment:** This capture contains suspicious HTTP and DNS activity consistent with a malware delivery investigation. The captured network evidence identifies the relevant hosts and requests; the malware label is based on the accepted lab result and should be treated as an attribution lead.

---

## Infection 2 - RedLine Stealer

### Q1. What is the victim machine's IP address?

**Investigation:** Inspect unique communicating host pairs. The relevant internal host initiates the suspicious HTTP activity identified in the following questions.

```zed
_path == "conn" | cut id.orig_h, id.resp_h | sort | uniq
```

![Infection 2 host identification](images/infection2-host-identification.png)

**Answer:** `192.168.75.146`

### Q2–Q3. Which IP received the HTTP POST requests, and how many requests were made?

**Investigation:** Filter HTTP records by the POST method. The screenshot shows three transactions to the same external IP address. A grouped count provides an alternative to counting the rows manually.

```zed
_path == "http" | method == "POST"
| count() by id.resp_h | sort -r count
```

![HTTP POST requests](images/infection2-http-post-requests.png)

**Answers:**

- Q2 - Destination IP: `5.181.156.252`
- Q3 - POST requests: `3`

POST requests can carry data to a remote server, but without examining their content they do not prove exfiltration.

### Q4–Q6. What domain hosted the binary, what was its URI, and what was the server IP?

**Investigation:** Review HTTP GET records and correlate the requested host, URI and destination IP.

```zed
_path == "http" | method == "GET"
| cut ts, id.orig_h, id.resp_h, host, uri, status_code
```

![Suspicious binary request](images/infection2-malware-download.png)

**Answers:**

- Q4 - Domain: `hypercustom[.]top`
- Q5 - URI: `/jollion/apines.exe`
- Q6 - Destination IP: `45.95.203.28`

### Q7. What were the source and destination IPs of the two Suricata network Trojan alerts?

**Investigation:** Filter the Suricata alert records by the relevant category, then compare their source and destination IPs with the HTTP evidence. Both alerts involve the same host pair observed during the binary request.

```zed
event_type == "alert" | alert.category == "A Network Trojan was detected"
| cut ts, src_ip, dest_ip, alert.signature, alert.category
```

![Suricata network Trojan alerts](images/infection2-suricata-alerts.png)

**Answer:** `192.168.75.146`, `45.95.203.28`

### Q8. What stealer family is associated with the suspicious domain?

**Investigation:** Use passive reputation and malware intelligence sources to research the domain. The room recommends URLhaus for this step. The accepted answer is RedLine Stealer; the retained screenshots demonstrate the network activity and IDS correlation, not an independent analysis of the executable.

**Answer:** `Redline Stealer`

**Assessment:** HTTP POST traffic and an executable request were identified, and two Suricata alerts corroborated the suspicious connection to the binary-hosting IP. The alert category alone does not prove that browser credentials or other sensitive information were stolen.

---

## Infection 3 - Phorpiex

### Q1. What is the victim machine's IP address?

**Investigation:** Deduplicate connection pairs and count distinct destinations by originating host. This highlights the internal system with the broadest observed network activity. Confirm the candidate against the subsequent HTTP records.

```zed
_path == "conn" | cut id.orig_h, id.resp_h | sort | uniq
| count() by id.orig_h | sort -r count
```

![Infection 3 host identification](images/infection3-host-identification.png)

**Answer:** `192.168.75.232`

### Q2–Q3. Which three C2 domains hosted the binaries, in chronological order, and what were their IP addresses?

**Investigation:** Filter HTTP records to the victim, sort by timestamp and inspect the host, destination IP and URI fields. Identify the first observed binary request for each relevant domain. Passive VirusTotal reputation checks provide additional context.

```zed
_path == "http" | id.orig_h == 192.168.75.232
| cut ts, id.resp_h, method, host, uri | sort ts
```

![Chronological HTTP activity and C2 domains](images/infection3-c2-domains.png)

![Domain reputation results](images/infection3-domain-reputation.png)

**Answers:**

| Order | Q2 - Domain | Q3 - IP address |
| --- | --- | --- |
| 1 | `efhoahegue[.]ru` | `162.217.98.146` |
| 2 | `afhoahegue[.]ru` | `199.21.76.77` |
| 3 | `xfhoahegue[.]ru` | `63.251.106.25` |

The IPs are historical observations from the capture, not necessarily the domains' current DNS resolutions.

### Q4. How many unique DNS queries were made to the first domain?

**Investigation:** Pivot from HTTP to DNS using the domain associated with the first IP address. Do not count HTTP requests or filter DNS on the HTTP destination IP: the DNS destination is normally a resolver.

```zed
_path == "dns" | query == "efhoahegue.ru" | sort | uniq | count()
```

![DNS transactions for the first domain](images/infection3-unique-dns-queries.png)

**Answer:** `2`

### Q5. How many binaries were downloaded from the first domain?

**Investigation:** Inspect the requested URIs for that domain. Five paths end in `.exe`; the remaining request is not an executable path. The count is based on the binary requests observed and the accepted lab answer; successful transfers can be further checked using HTTP status, response lengths and file metadata.

```zed
_path == "http" | host == "efhoahegue.ru" | cut uri
```

![Executable requests](images/infection3-binary-requests.png)

**Answer:** `5`

### Q6. What user-agent was used to download the binaries?

**Investigation:** Extract the HTTP user-agent from the transactions associated with the domain. Deduplicate identical strings. A user-agent is client-supplied and is not reliable proof of the actual operating system or browser.

```zed
_path == "http" | host == "efhoahegue.ru"
| cut user_agent | sort | uniq
```

![HTTP user-agent](images/infection3-user-agent.png)

**Answer:**

```text
Mozilla/5.0 (Macintosh; Intel Mac OS X 10.9; rv:25.0) Gecko/20100101 Firefox/25.0
```

### Q7. How many DNS records were present in the capture?

**Investigation:** Count all records in the DNS log without restricting the domain. The room calls these DNS connections, but the query actually counts DNS records (transactions), not distinct transport connections.

```zed
_path == "dns" | count()
```

![Total DNS record count](images/infection3-total-dns-records.png)

**Answer:** `986`

### Q8. What worm family is associated with the first domain?

**Investigation:** Use passive OSINT with the domain label in quotation marks, without visiting the domain. The VirusTotal community information previously reviewed associates the indicator with Phorpiex; ThreatFox IOC 1458178 was referenced in that comment. This is supporting context rather than proof of the payload's identity.

**Answer:** `Phorphiex` (the spelling accepted by TryHackMe). The standard family name is **Phorpiex**, also known as Trik.

**Assessment:** The third capture shows repeated HTTP requests for executables across three related domains. DNS records and HTTP metadata support the investigation, while passive OSINT provides a family attribution lead.

---

## Indicators of Compromise (IOCs)

These are historical network indicators from the laboratory captures. Validate relevance, age and ownership before using them in production detection or blocking rules.

| Infection | Type | Indicator | Context |
| --- | --- | --- | --- |
| 1 | Domain | `cambiasuhistoria[.]growlab[.]es` | HTTP 404 |
| 1 | Domain | `www[.]letscompareonline[.]com` | HTTP 404 |
| 1 | Domain / IP | `ww25[.]gocphongthe[.]com` / `199.59.242.153` | HTTP 200 response |
| 1 | Domain | `cab[.]mykfn[.]com` | DNS requests |
| 1 | Domain | `bhaktivrind[.]com` | Suspicious URI request |
| 1 | IP / Filename | `185.239.243.112` / `catzx.exe` | Executable request |
| 2 | IP | `5.181.156.252` | HTTP POST requests |
| 2 | Domain / IP | `hypercustom[.]top` / `45.95.203.28` | Binary request and IDS correlation |
| 2 | Filename | `apines.exe` | Requested executable |
| 3 | Domain / IP | `efhoahegue[.]ru` / `162.217.98.146` | Binary requests |
| 3 | Domain / IP | `afhoahegue[.]ru` / `199.21.76.77` | Binary requests |
| 3 | Domain / IP | `xfhoahegue[.]ru` / `63.251.106.25` | Binary requests |

## Defensive Takeaways

- Correlate Zeek HTTP, DNS and connection records with Suricata alerts instead of relying on a single log source.
- Investigate executable downloads from unusual domains, repeated HTTP requests and unexpected POST traffic in the context of the host's normal behavior.
- Pivot from network IOCs into endpoint telemetry to look for file creation, process execution and persistence. Network metadata alone cannot confirm those stages.
- Preserve PCAPs, log records and relevant endpoint evidence before containment. In a real incident, validate IOCs and isolate affected systems through approved response procedures.

## What I Learned

- Using Brim/Zed to filter by `_path`, IP address, HTTP method, status code and response size.
- Applying `cut`, `sort`, `uniq` and `count()` to reduce noise and distinguish unique values from total records.
- Correlating DNS queries with HTTP requests through domain names and historical destination addresses.
- Connecting Suricata detections to corresponding HTTP transactions and affected endpoints.
- Distinguishing suspicious network activity from confirmed malware execution or exfiltration, and treating passive IOC reputation as supporting evidence rather than definitive attribution.

## References

- [TryHackMe - Masterminds](https://tryhackme.com/room/masterminds)
- [Zeek documentation](https://docs.zeek.org/)
- [Suricata documentation](https://docs.suricata.io/)
- [VirusTotal](https://www.virustotal.com/)
- [URLhaus](https://urlhaus.abuse.ch/)
- [ThreatFox](https://threatfox.abuse.ch/)

**Evidence note:** Answers were checked against the completed-room screenshots. The write-up reconstructs the investigation from the supplied notes and captures shown in screenshots; the underlying PCAPs were not independently reprocessed for this document. The references above are research resources, not independently verified family-specific citations for every indicator.
