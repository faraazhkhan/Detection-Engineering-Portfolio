# LSASS Memory Dump via comsvcs.dll MiniDump

| | |
|---|---|
| **MITRE ATT&CK** | T1003.001 |
| **Tactic** | Credential Access |
| **Severity** | High |
| **Log source** | Windows process creation (Sysmon EID 1 or Security EID 4688 with command-line auditing) |
| **Required fields** | Image, OriginalFileName, CommandLine |
| **Rule file** | [`lsass-dump-comsvcs-minidump.yml`](./lsass-dump-comsvcs-minidump.yml) |
| **Status** | Validated (2026-11-26). Fired on the simulated technique in a lab. See Validation results. |

## What it detects
Detects rundll32 loading comsvcs.dll and calling its MiniDump export, by name or by ordinal 24, a living-off-the-land technique commonly used to dump LSASS memory and harvest credentials.

## Detection logic
rundll32.exe (or a renamed copy, caught via OriginalFileName) whose command line contains `comsvcs` and calls the dump function either by name (`MiniDump`) or by export ordinal (`#24` or `#+24`). The ordinal forms matter because `MiniDump` is export number 24 in comsvcs.dll, so `rundll32 comsvcs.dll,#24 <PID> dump.dmp full` does the same thing without the word MiniDump.

### Why the rule does not check for lsass.exe
The command line normally carries the target's numeric process ID (for example `684`), not the name `lsass.exe`, so the rule cannot confirm the target is LSASS from the command line alone. That is acceptable: there is almost no legitimate reason to dump a process through rundll32 and comsvcs.dll, so alerting on any use is the right design. During triage, check which process the PID belongs to (Sysmon EID 10 or process list) to confirm whether it was LSASS.

## How to test
Atomic Red Team T1003.001 includes a comsvcs.dll MiniDump test. List tests with `Invoke-AtomicTest T1003.001 -ShowDetailsBrief`. Run it only in an isolated lab VM.

## Expected false positives and tuning
- Rare. Administrators or support tools creating process dumps for troubleshooting.

Allow-list known admin hosts or the specific parent process of approved dump tooling. Anything touching LSASS should still be reviewed.

## Limitations
Does not catch other dump methods (Task Manager, procdump, direct API calls). The `#24` match is a plain substring, so it can also match longer ordinals that start with 24 (for example `#240`); this is unlikely in practice but worth knowing. Attackers can also obfuscate the command line or call the export through other loaders. Pair with LSASS process-access detection (Sysmon EID 10).

## Validation results
**Validated on 2026-11-26** in the lab described in [docs/lab-setup.md](../../../docs/lab-setup.md). The commands below were run by hand in an elevated PowerShell session on the test VM. The Sysmon, System and Security logs were then exported and the rule was run against them with Chainsaw.

| Test | Command | Result |
|---|---|---|
| Attack, run 1 | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).Id C:\lab\test.dmp full` from PowerShell | Fired, 2026-11-26 16:37:10 UTC. A dump file of about 55 MB was written |
| Attack, run 2 | `cmd /c "rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <pid> C:\lab\test2.dmp full"` typed in PowerShell | Fired. A dump file of about 55 MB was written |
| Attack, other process | `cmd /c "rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <Notepad pid> C:\lab\notepad.dmp full"` | Fired. See the limitation below |
| Benign control | `rundll32.exe shell32.dll,Control_RunDLL` | No hit |

PowerShell consumed the comma in run 1, so the logged command line was `comsvcs.dll MiniDump 676 ...`. The rule still matched, because it looks for `comsvcs` and `MiniDump` rather than the exact punctuation. Run 2 passed the command through `cmd /c`, which started `cmd.exe` as an intermediate process, so the comma stayed. That is the form attackers normally use.

The rule cannot tell which process is being dumped, because the command line holds only a PID. A MiniDump of Notepad matched too. Any hit is still worth checking, since dumping a process this way is unusual.

Not covered by this lab run: the ordinal form (`#24`), which is covered only by synthetic-event logic tests. Defender had an exclusion on `C:\lab` for this test, so the run says nothing about whether Defender would block the dump on a normal host.

## References
- https://attack.mitre.org/techniques/T1003/001/
