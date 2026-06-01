# Hunt: Credential Access and LSASS Interaction

## Hypothesis

An attacker may attempt to dump credentials by accessing LSASS memory or by launching known credential theft tooling.

## Required Data Sources

- Sysmon Event ID 10
- Sysmon Event ID 1
- Windows Security Event ID 4688
- EDR process access telemetry

## Splunk SPL

```spl
index=endpoint EventCode=10 TargetImage="*\lsass.exe"
GrantedAccess IN ("0x1010","0x1410","0x143a","0x1fffff")
| table _time host user SourceImage TargetImage GrantedAccess CallTrace
```

## Microsoft Sentinel KQL

```kql
DeviceEvents
| where ActionType has "OpenProcess"
| where AdditionalFields has "lsass.exe"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields
```

## Pivot Ideas

- Source process reputation
- User context
- Parent process chain
- Recently created files in temp directories
- Network connections from suspicious process

## Response Actions

- Isolate host if malicious activity is confirmed.
- Acquire volatile evidence if required.
- Reset credentials for affected users.
- Review lateral movement activity.
