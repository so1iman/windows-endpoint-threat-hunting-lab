# Hunt: Suspicious PowerShell

## Hypothesis

An attacker may use PowerShell to execute encoded commands, download payloads, or perform discovery while attempting to avoid basic command-line inspection.

## Required Data Sources

- Windows Security Event ID 4688
- PowerShell Script Block Logging Event ID 4104
- Sysmon Event ID 1
- EDR process telemetry
- Proxy/DNS logs

## Splunk SPL

```spl
index=endpoint (EventCode=4688 OR EventCode=1)
(Image="*\powershell.exe" OR New_Process_Name="*\powershell.exe")
(CommandLine="*-enc*" OR CommandLine="*-encodedcommand*" OR CommandLine="*DownloadString*" OR CommandLine="*IEX*")
| table _time host user ParentImage Image CommandLine
```

## Microsoft Sentinel KQL

```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", "DownloadString", "IEX", "FromBase64String")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

## Pivot Ideas

- Parent process
- Script block content
- Destination IP or domain
- User logon session
- Child processes spawned by PowerShell

## Escalation Criteria

Escalate when encoded PowerShell is combined with external download, suspicious parent process, credential access, or lateral movement indicators.
