# Lab setup

How the rules marked Validated were tested.

## Environment
- VMware Workstation Pro on a Windows 10 host.
- Test VM: Windows 10 Pro (build 19041), isolated, with snapshots so it can be rolled back.
- Sysmon with the SwiftOnSecurity configuration. It provides process creation events (Event ID 1) with `Image`, `OriginalFileName`, `ParentImage` and `CommandLine`.
- Chainsaw (WithSecure) with its `sigma-event-logs-all.yml` mapping, used to run the Sigma rules against exported event logs.
- Defender exclusions on the lab folders, so the test files were not deleted. Results therefore say nothing about Defender's own detections.
- For the certutil test only, Defender real-time and tamper protection were switched off, because Defender blocked the command from starting. See that rule's write-up.

## Method
1. Run each benign control first, then the simulated technique, in an elevated PowerShell session.
2. Export the logs: `wevtutil epl "Microsoft-Windows-Sysmon/Operational" sysmon.evtx`, and the same for System and Security.
3. Run the rules: `chainsaw hunt <evtx folder> -s <rules folder> --mapping mappings/sigma-event-logs-all.yml`.
4. Record which rules fired, with timestamps and command lines, in each rule's write-up. A rule is marked Validated only if it fired on the simulated technique.

PowerShell tests were launched as `powershell -c "..."`, because a cmdlet typed into an already-open session creates no process creation event.

The techniques were run by hand from the commands listed in each write-up. Atomic Red Team was installed on the VM but its tests were not used for these results.

## Limits
Chainsaw is a stand-in for a SIEM's rule engine, so this checks that the rule logic matches real Windows events, not how a particular SIEM behaves. The benign controls are a handful of commands on a clean VM and are not a false-positive study.
