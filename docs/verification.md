# CommandShield lab verification

For the standalone .NET service and terminal client, see the [0xBΛRRΛ verification record](v4/VERIFICATION.md).

The verified implementation is `c84c762808a7c5771e5f0c9a75478549fb9b7969`, tested as merge `b7eb2b014c0a7d6bae352d4208149ea9701c8cc0` on 2026-10-23 and integrated by [PR #5](https://github.com/ob3mor/Threate-WIN-Hunter/pull/5). Runtime checks used disposable GitHub-hosted Windows/Linux machines. Docker was unavailable on the primary workstation, and no policy experiment ran there.

## Current retained evidence

| Execution | Results | Original artifacts |
|---|---|---|
| [Windows-native 39982987945](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987945) — entire workflow PASS | Full private collector CLI/checkpoint; eight exact source marker matches within **32.11 seconds**; 32 total delivered events; actual offline AppLocker block, allowed CMD, durable replay without duplicates and exact logging/policy restoration | [Run and manifest](../tests/evidence/runs/native-39982987945/README.md) |
| [Windows/Linux/browser 39982987869](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987869) — entire workflow PASS | Ten redacted source records/replay; four persisted scheduled synthetic rules; CMD refinement; nine native dashboard panels/export/import; dedicated-identity access tests; ILM; twenty identical restored documents; populated-stack restart and cleanup; trusted-TLS Chromium dashboard/count-panel/Discover verification | [Run, exports, three genuine screenshots and manifest](../tests/evidence/runs/integration-39982987869/README.md) |
| Same-head combined cases | **15 execution PASS, zero FAIL, one NOT RUN** (T11 ASR behavior), with expected/actual results, environment, full tested commit and versioned command references per case | [Report](../tests/evidence/runs/integration-39982987869/combined/execution-report.md) · [Metadata](../tests/evidence/runs/integration-39982987869/combined/execution-matrix.json) |
| Static and unit checks | 53 tests ran successfully with one Windows symlink skip; sample/repository/evidence checks passed. Linux also exercises the symlink guard. | [Implementation Windows/Linux CI](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982988000) · [Current validation workflow](https://github.com/ob3mor/Threate-WIN-Hunter/actions/workflows/validate.yml) |

The native node is a same-VM loopback deployment. Linux source ingestion is a separate redacted artifact/batch path. Neither establishes a remote private tunnel. Synthetic detection inputs carry `commandshield.synthetic=true`; they are separate from actual endpoint delivery and local enforcement evidence. Severity tables include sequence building blocks and tuning trials, rather than independent incident counts.

Original retained bytes are checked against SHA-256 manifests on Windows and Linux. The [evidence index](../tests/evidence/README.md) explains the two current packages and immutable historical archives.

## Acceptance and limits

The leader explicitly delegated assessment and acceptance of completed work. The [dated scoped acceptance](../tests/evidence/leader-acceptance-2026-10-23.md) records the verified scope and exceptions; independent peer review is not claimed. Original hashed reports retain their earlier review labels, and `tests/evidence/index.json` remains a separate independent-review ledger. Its NOT RUN records are not the current execution results.

- **ASR / T11:** Audit configuration/readback/restoration passed, but no applicable 1122 behavior event was observed. Behavior and ASR enforcement remain unproven.
- **Windows recovery:** The leader selected hosted runners because no snapshot-capable isolated VM was available. VM snapshot/lockout recovery remains NOT RUN. Same-host index restore does not establish VM or off-host disaster recovery.
- **Other coverage:** Separate-endpoint private tunneling, sustained production sizing and a teammate live presentation remain unproven. Only Arwa's own PR establishes a teammate contribution workflow; other clone/push confirmations are unavailable.
- **Repository access:** Authenticated CLI accesses exactly `ob3mor/Threate-WIN-Hunter`; the connector returned 404. Branch protection returned HTTP 403 on the observed private-repository plan and is not claimed enabled.
- **Cloud:** Azure has no approved resource/cost scope and remains unprovisioned; see [optional cloud](scope.md#optional-cloud).

## Historical attempts

The current checkout keeps the two complete final runs. Superseded artifacts remain recoverable, with their original manifests, in [the pre-cleanup Git snapshot](https://github.com/ob3mor/Threate-WIN-Hunter/tree/b92bea7e53311829147b24e190fc984084ae812d/tests/evidence/runs). [The earlier verification record](https://github.com/ob3mor/Threate-WIN-Hunter/blob/b92bea7e53311829147b24e190fc984084ae812d/docs/verification.md) preserves the full chronology.

Earlier delivery runs passed at 79.19 seconds (core reader, 39872033672) and 110.94 seconds (full CLI, 39881370276). Later attempts failed the original 120-second limit at 125.21, 123.19 and 127.00 seconds. Bounded create-only bulk delivery fixed the measured bottleneck without granting maintenance privileges; the final 32.11-second result is recorded separately above.

Other observed failures included stale AppID enforcement after XML restoration, legacy Kibana routes, missing sequence ancestry, RBAC mapping, and snapshot/restart failure. [Run 39942160825](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39942160825) exposed `disk_threshold`/`restore_in_progress` allocation denials, subsequent red health and unavailable cleanup; browser verification never started. Disk headroom and bounded failed-target cleanup were repaired. Run 39944887401 completed integration/roles/restore/restart successfully before owner cancellation, but its later Discover navigation failed. The modern slug-route repair subsequently passed in the complete final workflow. These failures and cancellations are not rewritten as successful overall runs.
