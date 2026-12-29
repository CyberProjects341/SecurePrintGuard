# SecurePrintGuard Threat Model

## Assets Protected

- Windows workstations and servers running the Print Spooler service (`spoolsv.exe`)
- Administrative credentials and system integrity (preventing `SYSTEM`-level privilege escalation)
- Print integrity and network segmentation (preventing unauthorized print shares)

## MITRE ATT&CK Mapping

| Event ID | Behavior                       | Technique                                                                                      | Risk     | Mitigation                                                      |
| :------- | :----------------------------- | :--------------------------------------------------------------------------------------------- | :------- | :-------------------------------------------------------------- |
| **307**  | Document printed               | Baseline auditing (supports spotting **T1119** / **T1499**)                                    | `INFO`   | Monitor baseline volume and off-hours activity                  |
| **316**  | Driver installation attempt    | **T1210** (Exploitation of Remote Services), **T1068** (Exploitation for Privilege Escalation) | `HIGH`   | `RestrictDriverInstallationToAdministrators = 1`                |
| **800**  | New network printer connection | **T1569.002** (Service Execution), **T1021.002** (SMB/Windows Admin Shares)                    | `MEDIUM` | `RegisterSpoolerRemoteRpcEndPoint = 2` & optional TCP 445 block |
