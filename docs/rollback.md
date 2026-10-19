# Windows rollback contract

No policy-changing script is run on the developer workstation. Hager owns tested policy export and restoration on the isolated lab.

Before a change, save the effective advanced audit policy, Local GPO export, AppLocker policy and Defender ASR per-rule states using supported Microsoft tooling for the exact OS. Store originals privately, record a hash and confirm the recovery administrator works. Take and verify a disposable-VM snapshot. Record what was absent as well as present so rollback does not replace unknown values with guessed defaults.

Apply only the reviewed Audit configuration. Validate legitimate operations. Limited enforcement requires the prior audit review and a safe test identity. On failure, restore the exact original policy through the supported management mechanism, refresh/restart only as required, then verify effective policy, ordinary PowerShell/CMD behavior and the test case. A registry import alone may not reverse effective policy managed elsewhere.

Evidence must show baseline, change, audit result, limited block result, restored state and allowed operations. If restoration cannot be demonstrated, do not claim CS-28 complete. Use the VM snapshot as the independent recovery path; never experiment on the primary machine.
