# Windows Endpoint Threat Hunting Lab

![Endpoint Security](https://img.shields.io/badge/Endpoint-Windows%20%7C%20Sysmon-blue)
![Threat Hunting](https://img.shields.io/badge/Threat%20Hunting-Hypothesis%20Driven-green)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-red)

A practical endpoint threat hunting lab using Windows Event Logs, Sysmon-style telemetry, and SIEM queries.

## Hunts Included

| Hunt | Data Sources | ATT&CK |
|---|---|---|
| Suspicious PowerShell | 4688, 4104, Sysmon Event ID 1 | T1059.001 |
| Credential Dumping | Sysmon Event ID 10, Security logs | T1003.001 |
| Persistence via Run Keys | Sysmon Event IDs 12/13/14 | T1060 |
| Scheduled Task Creation | Event IDs 4698/4702 | T1053.005 |
| LOLBin Abuse | Process creation telemetry | T1218 |

## Lab Assumptions

- Events are synthetic and designed for detection logic demonstration.
- Queries are examples and should be tuned before production use.
- The goal is to show hunting methodology, not to provide a bypass or exploit guide.


## Disclaimer

This repository is for defensive security education and portfolio demonstration only. All logs, indicators, rules, and examples are synthetic, sanitized, or publicly available. No proprietary employer data, customer data, credentials, private telemetry, or live malware are included.

