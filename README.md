# Penetration Testing Documentation
## ARP Filtering Absence & Firewall Misconfiguration

> **Purpose:** This is a personal study and documentation of penetration testing techniques.
> All commands, outputs, and findings presented here are for **educational purposes only**.
> No real targets were harmed. IP addresses and MAC addresses have been anonymized.

---

| | |
|---|---|
| **Author** | Parham Seyfi Atashgah |
| **Date** | 2026-08-04 |
| **Topic** | Network layer security weaknesses: ARP filtering and stateful firewall absence |
| **Tools Covered** | Metasploit, nmap, arp scan |
| **Purpose** | Educational documentation of pentesting methodology |

---

## Table of Contents

1. [Overview](#1-overview)
2. [Network Concepts](#2-network-concepts)
3. [Tools & Techniques](#3-tools--techniques)
4. [Findings](#4-findings)
5. [Attack Scenario](#5-attack-scenario-theoretical)
6. [Remediation](#6-remediation)
7. [References](#7-references)

---

## 1. Overview

This document covers two commonly found network layer security weaknesses in internal subnets: the absence of ARP scan filtering at the switch level, and the absence of stateful packet inspection on host machines. Together these two conditions create a realistic path for a man in the middle attack on any host in the subnet.

The document walks through the tools used to detect these conditions, explains what the output means at a technical level, describes the theoretical attack chain they enable, and provides ranked remediation steps.

---

## 2. Network Concepts

### Subnet Calculation Example

Before scanning, a tester always calculates subnet boundaries to understand the full host range.

```
Example address:  x.x.x.x/21
Mask:             255.255.248.0

Third octet:   x  = 00000xxx
Mask:        248  = 11111000
AND          ──────────────
Network:       0  = 00000000  →  x.x.0.0

Host bits all 1  →  Broadcast: x.x.7.255
Host range:          x.x.0.1  –  x.x.7.254  (2,046 hosts)
```

The broadcast address is used as a reference only — never as a scan target, as sending packets to it would affect every host on the subnet simultaneously.

### What is ARP and Why It Matters

ARP (Address Resolution Protocol) maps IP addresses to MAC addresses at Layer 2. It has no built in authentication — any host can send a gratuitous ARP reply claiming any IP to MAC mapping, and other hosts will accept it without question.

On a hardened network, managed switches enforce **Dynamic ARP Inspection (DAI)**, which validates ARP packets against a trusted DHCP binding table before forwarding them. When DAI is absent, ARP spoofing is trivially possible.

### What is an ACK Scan

A normal TCP connection goes: `SYN → SYN ACK → ACK`. An ACK scan skips the SYN and sends only the ACK with no prior handshake.

- A **stateful firewall** drops it silently → port appears **FILTERED** (no response)
- A host with **no stateful firewall** replies with RST → port appears **UNFILTERED**

This makes the ACK scan a reliable firewall fingerprinting technique — it tells you not whether a port is open, but whether a stateful firewall is present at all.

---

## 3. Tools & Techniques

### Tool 1 — Metasploit ACK Scanner (Firewall Fingerprinting)

**Module:** `auxiliary/scanner/portscan/ack`

**Purpose:** Determine whether a stateful firewall is enforced on the target host.

```
msf > use auxiliary/scanner/portscan/ack
msf auxiliary(scanner/portscan/ack) > set RHOSTS x.x.x.x
RHOSTS => x.x.x.x
msf auxiliary(scanner/portscan/ack) > set THREADS 10
THREADS => 10
msf auxiliary(scanner/portscan/ack) > set PORTS 0-1000,8000
PORTS => 0-1000,8000
msf auxiliary(scanner/portscan/ack) > exploit

[*] TCP UNFILTERED x.x.x.x:1
[*] TCP UNFILTERED x.x.x.x:7
[*] TCP UNFILTERED x.x.x.x:17
[*] TCP UNFILTERED x.x.x.x:18
[*] TCP UNFILTERED x.x.x.x:21
[*] TCP UNFILTERED x.x.x.x:24
[*] TCP UNFILTERED x.x.x.x:28
[*] TCP UNFILTERED x.x.x.x:33
[*] TCP UNFILTERED x.x.x.x:41
[*] TCP UNFILTERED x.x.x.x:43
[*] TCP UNFILTERED x.x.x.x:49
[*] TCP UNFILTERED x.x.x.x:51
[*] TCP UNFILTERED x.x.x.x:67
[*] TCP UNFILTERED x.x.x.x:68
[*] TCP UNFILTERED x.x.x.x:80
[*] TCP UNFILTERED x.x.x.x:88
[*] TCP UNFILTERED x.x.x.x:95
[*] TCP UNFILTERED x.x.x.x:99
[*] TCP UNFILTERED x.x.x.x:110
[*] TCP UNFILTERED x.x.x.x:111
[*] TCP UNFILTERED x.x.x.x:113
[*] TCP UNFILTERED x.x.x.x:115
[*] TCP UNFILTERED x.x.x.x:137
[*] TCP UNFILTERED x.x.x.x:139
[*] TCP UNFILTERED x.x.x.x:143
[*] TCP UNFILTERED x.x.x.x:150
[*] TCP UNFILTERED x.x.x.x:162
[*] TCP UNFILTERED x.x.x.x:179
[*] TCP UNFILTERED x.x.x.x:180
[*] TCP UNFILTERED x.x.x.x:443
[... ~200 ports total returned UNFILTERED ...]

[*] Auxiliary module execution completed
```

**Reading the output:**

| Result | Meaning |
|--------|---------|
| `UNFILTERED` | RST returned on unsolicited ACK — no stateful firewall present |
| `FILTERED` | No response — a stateful firewall dropped the packet |

> **Note on LHOST warning:** If you see `Unknown datastore option: LHOST` — this is expected. The ACK scanner is passive and only needs `RHOSTS`. `LHOST` is not a valid option for this module.

---

### Tool 2 — nmap Service Version Detection

**Purpose:** Identify what services are listening on the target and cross check the ACK scan.

```bash
nmap -Pn -sV x.x.x.x
```

**Flag explanation:**
- `-Pn` — skip ping/host discovery; treat host as up (useful when ICMP is blocked)
- `-sV` — probe detected ports for service banner and version

**Example output:**

```
Starting Nmap 7.99 at 2026-08-04
Nmap scan report for x.x.x.x
Host is up (0.21s latency).
Not shown: 998 closed tcp ports (reset)

PORT     STATE    SERVICE  VERSION
7/tcp    filtered echo
5060/tcp filtered sip

MAC Address: xx:xx:xx:xx:xx:xx (Unknown)
```

**Interpreting the three port states:**

| State | Count | Meaning |
|-------|-------|---------|
| `closed` (RST returned) | 998 | Port not listening, but host reachable — no firewall dropping packets |
| `filtered` (no response) | 2 | Something is specifically blocking these ports |
| `open` | 0 | No services listening on scanned range |

Only two ports had any filtering. 998 others were reachable with no network level barrier — consistent with what the ACK scan showed.

---

### Tool 3 — arp scan (Layer 2 Host Discovery)

**Purpose:** Discover all live hosts on the local subnet at Layer 2, bypassing IP level firewalls.

```bash
sudo arp-scan --local
```

**Why ARP instead of a ping sweep:**
ARP operates below IP — it cannot be blocked by iptables, Windows Firewall, or any host based IP filter. Any host that has communicated on the network recently must respond to ARP requests for its IP. This makes arp scan the most reliable host discovery method on a local segment.

**Example output:**

```
Interface: wlan0, type: EN10MB, MAC: xx:xx:xx:xx:xx:xx, IPv4: x.x.x.x
Starting arp-scan 1.10.0 with 2048 hosts

x.x.0.1     xx:xx:xx:xx:xx:xx    (Gateway)
x.x.0.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.0.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.1.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.2.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.3.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.4.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.5.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.6.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
x.x.7.x     xx:xx:xx:xx:xx:xx    (Unknown: locally administered)
[... additional hosts across subnet ...]
x.x.0.1     xx:xx:xx:xx:xx:xx    (DUP: 2)

153 hosts discovered. 0 scan errors.
```

**Key observations:**
- All hosts across the full /21 responded with no rate limiting or filtering applied.
- The gateway appeared twice (DUP: 2), which can indicate ARP cache instability or a misconfigured device on the network.
- "Locally administered" MACs indicate devices using randomized MAC addresses (common in modern phones and laptops).
- A hardened network running DAI would have flagged and dropped unauthorized ARP broadcasts before they reached this many hosts.

---

## 4. Findings

### Finding 1 — ARP Scan Not Filtered Across Subnet

| Field | Value |
|-------|-------|
| **Severity** | High |
| **CVSS 3.1 Score** | 8.8 |
| **CVSS 3.1 Vector** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L` |
| **CWE** | CWE-923: Improper Restriction of Communication Channel to Intended Endpoints |

**Description:**

When a subnet does not enforce Dynamic ARP Inspection (DAI) or port security on its managed switches, any host on the network can enumerate every other device's IP and MAC address instantly. More critically, it can send gratuitous ARP replies to overwrite the ARP cache of any host — the core step of an ARP spoofing attack.

**CVSS Breakdown:**

| Metric | Value | Rationale |
|--------|-------|-----------|
| Attack Vector | Adjacent (A) | Requires presence on the same L2 segment |
| Attack Complexity | Low (L) | Standard tools, no special conditions |
| Privileges Required | None (N) | No authentication needed |
| User Interaction | None (N) | Victim takes no action |
| Scope | Changed (C) | Attack pivots from one host to the entire subnet |
| Confidentiality | High (H) | Full traffic interception possible |
| Integrity | High (H) | Traffic injection into streams possible |
| Availability | Low (L) | Disruption possible but secondary |

---

### Finding 2 — Stateful Firewall Absent on Host

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **CVSS 3.1 Score** | 6.5 |
| **CVSS 3.1 Vector** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| **CWE** | CWE-1188: Insecure Default Initialization of Resource |

**Description:**

An ACK scan returning `UNFILTERED` on the majority of ports indicates that the host's TCP stack is responding to unsolicited ACK packets with RST — which a stateful firewall would have dropped silently. This means any port that becomes open (new service, misconfiguration, or malware callback) is immediately reachable from the subnet with no network level barrier. Combined with Finding 1, a spoofed attacker can probe the host freely.

---

## 5. Attack Scenario (Theoretical)

This chain is documented to illustrate the real world impact of the two findings above. It describes what an attacker *could* do under these network conditions.

```
Phase 1 — Host Discovery
──────────────────────────────────────────────────────────────────
Attacker runs arp-scan on their subnet.
  → All hosts respond: IPs and MACs enumerated instantly.
  → Gateway identified.
  → Target selected.

Phase 2 — ARP Cache Poisoning
──────────────────────────────────────────────────────────────────
Attacker sends gratuitous ARP replies:
  → To victim:  "Gateway x.x.x.1 is at MAC [attacker's MAC]"
  → To gateway: "Victim  x.x.x.x is at MAC [attacker's MAC]"

No DAI is present → switch forwards the spoofed replies unchanged.
Victim and gateway silently update their ARP caches.
All traffic between them now flows through the attacker.

Phase 3 — Man in the Middle
──────────────────────────────────────────────────────────────────
Attacker enables IP forwarding to pass traffic through normally:
  # echo 1 > /proc/sys/net/ipv4/ip_forward

Attacker can now:
  • Read all unencrypted traffic (HTTP, FTP, Telnet, SIP)
  • Attempt HTTPS downgrade if HSTS is not enforced
  • Capture credentials, session tokens, cookies

Phase 4 — Why the Absent Firewall Compounds the Risk
──────────────────────────────────────────────────────────────────
With no stateful firewall on the target host:
  • Outbound connections from injected payloads (reverse shells)
    are not blocked at the network layer.
  • Any port the attacker triggers open becomes reachable
    with no barrier between them and the service.
```

**Why this is silent:** ARP operates at Layer 2, below the visibility of most endpoint security tools. No log entry is created on the victim when its ARP cache is overwritten. Without a network IDS or DAI logging, there is no detection point.

---

## 6. Remediation

Ranked by priority and implementation effort.

### R-1 (Critical) — Enable Dynamic ARP Inspection

DAI validates ARP packets against the switch's DHCP snooping table. A spoofed gratuitous ARP is dropped at the switch before it ever reaches a host.

```
! Cisco IOS
ip dhcp snooping
ip dhcp snooping vlan 10

ip arp inspection vlan 10

interface GigabitEthernet0/1
 ip arp inspection trust
 ip dhcp snooping trust
```

---

### R-2 (High) — Deploy Host Based Stateful Firewall

Default deny inbound on every host. Even if an attacker achieves Layer 2 adjacency, they cannot probe or deliver payloads through the firewall.

```bash
# Linux — iptables
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j ACCEPT   # allow SSH only

iptables-save > /etc/iptables/rules.v4
```

---

### R-3 (High) — Deploy ARP Anomaly Detection

```bash
# Linux — arpwatch
sudo apt install arpwatch
sudo systemctl enable --now arpwatch
# Logs to syslog; configure SIEM or email alerting
```

Alternatively: Suricata with ARP rules, or XArp on Windows endpoints.

---

### R-4 (Medium) — Enforce Switch Port Security

```
interface FastEthernet0/1
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security mac-address sticky
```

---

### R-5 (Medium) — Segment with VLANs

ARP cannot cross a routed boundary. VLANs limit the blast radius of any single compromised host to its own segment.

| VLAN | Purpose |
|------|---------|
| 10 | Client devices |
| 20 | Servers |
| 30 | IoT / unknown devices |
| 40 | Management |

---

## 7. References

| Resource | URL |
|----------|-----|
| CWE-923 | https://cwe.mitre.org/data/definitions/923.html |
| CWE-1188 | https://cwe.mitre.org/data/definitions/1188.html |
| CVSS 3.1 Calculator | https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator |
| Cisco DAI Guide | https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3750/software/release/12-2_55_se/configuration/guide/scg3750/swdynarp.html |
| arpwatch | https://ee.lbl.gov/arpwatch/ |
| Metasploit ACK Module | https://www.rapid7.com/db/modules/auxiliary/scanner/portscan/ack/ |
| nmap Reference | https://nmap.org/book/man.html |

---

*Documentation authored by Parham Seyfi Atashgah — 2026-08-04.*
*This document is for educational purposes only. All IP addresses and MAC addresses shown are anonymized.*
