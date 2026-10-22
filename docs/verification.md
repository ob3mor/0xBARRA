# Verification record

## Observed environment and source availability

The target repository was verified as ob3mor/Threate-WIN-Hunter, private and empty before bootstrap. Authenticated local GitHub CLI access works as ob3mor; the connected GitHub tool returned 404 for the same repository. No repository substitution was used.

The previous /mnt/data/commandshield-starter.zip is unavailable on this Windows host. The corresponding C:/mnt/data path and project workspace were checked; no starter archive was found. Foundation files were built from inspected task requirements rather than claiming to have recovered the archive.

## Executed locally

- Python 3.12: `python -m unittest discover -s tests -v`: 19 tests passed, including the regression guard against raw host-secret mounts in non-root services.
- `python scripts/validate_samples.py`: five labelled synthetic fixture contracts passed.
- `python scripts/validate_repository.py`: static Compose guardrails, dependency graph and limited tracked-file credential-pattern checks passed.
- `git diff --check`: passed at publication preparation.

## GitHub static validation

Bootstrap commit: 8c018d773a478c6ddcd5e5052a0a5da3d5930a96. The actual [Validate run](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39248306383) completed successfully on Linux and Windows, including Compose configuration and shell syntax checks on Linux.

Branch-protection read returned HTTP 403: "Upgrade to GitHub Pro or make this repository public to enable this feature." The repository remains private. Review/merge policy is documented, but enforced branch protection is unavailable under the observed plan; it is not claimed as enabled.

## Live container validation

The [local stack run](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39331281012) on implementation commit b20d827c76b769bf61d138c1ff26f8325d5cbbe3 completed successfully. It started both pinned images, verified TLS/hostname trust, rejected unauthenticated Elasticsearch access, confirmed active Basic licensing, checked cluster health and Kibana availability, indexed/searched a labelled synthetic marker and deleted only its uniquely named test index. Service restart and a second smoke check passed. The disposable runner lab and volumes were cleaned up successfully.

The [matching static run](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39331280904) passed on Windows and Linux. An earlier runtime attempt failed during credential initialization; that failure remains in GitHub history. The correction stages protected host file secrets into a private root-owned/group-readable volume for the official non-root container users. Host files remain private and Kibana sensitive settings are loaded through its keystore.

This is real container validation on a GitHub Linux runner. It does not prove Windows source telemetry, a teammate's environment or policy enforcement.

## Separate checks still required

Docker is not installed on the current Windows host, so container checks were NOT RUN on that host. The successful runner results above are separate and linked to the actual tested implementation commit.

No isolated Windows VM was provisioned. Source event collection, Elastic Agent/Winlogbeat delivery, ECS normalization on live data, live detection rules, dashboard export, AppLocker/ASR Audit/Block and rollback remain NOT RUN. No real policy change was made to the primary workstation. RBAC identity creation, storage retention and snapshot restore remain unvalidated.

No Azure resources were provisioned and no paid-cloud approval was assumed. Teammate clone/pull and PR evidence remain outstanding. Trello roles and GitHub access observations are recorded in team-access.md. Foundation implementation must not close runtime-dependent tasks without evidence.

## Hunting and validation implementation — 2026-10-23

See the [per-task implementation record](../tests/evidence/implementation-2026-10-23.md) for the registry inspector, ECS/evidence validators, sixteen-case plan, four hunting hypotheses, disabled EQL candidates and investigation playbooks. Local implementation checks passed with the explicitly recorded symlink skip; all sixteen live acceptance cases remain NOT RUN. Independent review and actual endpoint/Kibana/policy evidence remain outstanding. Any later runner EQL result concerns only synthetic data and is recorded separately from scheduled rule alerts.
