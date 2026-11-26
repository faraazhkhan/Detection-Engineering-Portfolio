# Certutil Used to Download a File from a URL

| | |
|---|---|
| **MITRE ATT&CK** | T1105 |
| **Tactic** | Command and Control |
| **Severity** | Medium |
| **Log source** | Windows process creation events with command-line logging |
| **Required fields** | Image, OriginalFileName, CommandLine, ParentImage, User |
| **Rule file** | [`certutil-url-download.yml`](./certutil-url-download.yml) |
| **Status** | Validated (2026-11-26). Fired on the simulated technique in a lab. See Validation results. |

## What it detects
Detects certutil.exe being used to fetch a file from a web address, a living-off-the-land way to download payloads using a trusted Windows tool.

## Detection logic
certutil.exe (or a renamed copy, caught by `OriginalFileName`) with one of:
- `urlcache` and an `http` address (the classic `certutil -urlcache -split -f http://...`; `http` also matches `https`).
- `verifyctl` and an `http` address, a less well-known way to make certutil fetch a file.
- `urlcache` and an `ftp://` address.

## How to test
In an isolated Windows VM, run `certutil -urlcache -f http://127.0.0.1/test.txt out.txt` against a local web server. Atomic Red Team has certutil download tests under T1105.

## Expected false positives and tuning
- Rare. Administrators testing certificate revocation URLs or fetching a certificate or CRL.

Few legitimate uses exist. Allow-list known certificate tooling if it fires, and check what file was written and where.

## Limitations
- Command-line obfuscation can defeat literal matching: quotes or carets inserted inside the option name, extra spacing, or environment-variable expansion.
- This rule sees the download attempt only. Whatever happens to the file afterwards (it is saved, run, or loaded) needs file-creation, process and network events correlated with it.
- Other tools do the same job (bitsadmin, curl, PowerShell) and need their own coverage.

## Validation results
**Validated on 2026-11-26** in the lab described in [docs/lab-setup.md](../../../docs/lab-setup.md). The commands below were run by hand in an elevated PowerShell session on the test VM. The Sysmon and System logs were then exported and the rule was run against them with Chainsaw.

| Test | Command | Result |
|---|---|---|
| Attack | `certutil -urlcache -split -f http://example.com/index.html C:\lab\index.html` | Fired, 2026-11-26 17:24:43 UTC |
| Benign control | `certutil -hashfile C:\lab\chainsaw.zip SHA256` | No hit |

Sample matching event (Sysmon Event ID 1): `CommandLine: "C:\Windows\system32\certutil.exe" -urlcache -split -f http://example.com/index.html C:\lab\index.html`.

Notes from the test:
- Defender blocked this command at launch (`Access is denied`) on the first attempts, including a renamed copy of certutil. A process that never starts produces no process creation event, so the rule never sees it. To test the rule, Defender real-time and tamper protection were switched off briefly in the VM. On a host where Defender blocks the download this way, the attempt is stopped, but the rule still matters on hosts without that protection and for variants that are not blocked.
- The web server returned 404 and no file was saved. The rule keys on the process launch and its command line, not on whether the download succeeded.

Not covered by this lab run: the renamed-copy case (`OriginalFileName`), because it was blocked by Defender, and the `verifyctl` and `ftp://` branches. These are covered only by synthetic-event logic tests.

## References
- https://attack.mitre.org/techniques/T1105/
