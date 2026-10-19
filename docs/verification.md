# Verification record

## Observed environment and source availability

The target repository was verified as ob3mor/Threate-WIN-Hunter, private and empty before bootstrap. Authenticated local GitHub CLI access works as ob3mor; the connected GitHub tool returned 404 for the same repository. No repository substitution was used.

The previous /mnt/data/commandshield-starter.zip is unavailable on this Windows host. The corresponding C:/mnt/data path and project workspace were checked; no starter archive was found. Foundation files were built from inspected task requirements rather than claiming to have recovered the archive.

## Executed locally

- Python 3.12: `python -m unittest discover -s tests -v`: 18 tests passed.
- `python scripts/validate_samples.py`: five labelled synthetic fixture contracts passed.
- `python scripts/validate_repository.py`: static Compose guardrails, dependency graph and limited tracked-file credential-pattern checks passed.
- `git diff --check`: passed at publication preparation.

## GitHub static validation

Bootstrap commit: 8c018d773a478c6ddcd5e5052a0a5da3d5930a96. The actual [Validate run](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39248306383) completed successfully on Linux and Windows, including Compose configuration and shell syntax checks on Linux.

Branch-protection read returned HTTP 403: "Upgrade to GitHub Pro or make this repository public to enable this feature." The repository remains private. Review/merge policy is documented, but enforced branch protection is unavailable under the observed plan; it is not claimed as enabled.

## Separate checks still required

Docker is not installed on the current Windows host, so local Compose rendering, container startup, TLS/auth/license checks, Kibana availability and index/search smoke were NOT RUN here. The GitHub Actions result must be linked separately when observed; the workflow file itself is not proof of a successful run.

No isolated Windows VM was provisioned. Source event collection, Elastic Agent/Winlogbeat delivery, ECS normalization on live data, live detection rules, dashboard export, AppLocker/ASR Audit/Block and rollback remain NOT RUN. No real policy change was made to the primary workstation. RBAC identity creation, storage retention and snapshot restore remain unvalidated.

No Azure resources were provisioned and no paid-cloud approval was assumed. Teammate clone/pull and PR evidence remain outstanding. Trello roles and GitHub access observations are recorded in team-access.md. Foundation implementation must not close runtime-dependent tasks without evidence.
