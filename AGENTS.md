# CommandShield contributor instructions

Read README.md, docs/ARCHITECTURE.md, docs/WORKFLOW.md, docs/verification.md and the linked task before editing. Verify origin is exactly https://github.com/ob3mor/Threate-WIN-Hunter. Preserve existing work and dependencies. Trello prompts are written in English.

## Scope and ownership

- Omar: architecture, local infrastructure, integration, repository and CI.
- Hager: windows/policies/, local GPO, AppLocker and Defender ASR.
- Rawda: windows/logging/, windows/inspection/, logging/sysmon/, event collection.
- Arwa: detection/, logging/elastic/ and rule validation.
- Mariam: tests/, evidence quality, data contracts and investigation playbooks.

Coordinate shared-file changes in the PR. Use feature/cs-NN-owner branches and small reviewable commits. Do not force push main. Initial publication bootstraps an empty repository; subsequent work uses PRs. Require peer review before marking task completion. Do not impersonate a reviewer or claim teammate access based on your own login.

## Safety and evidence

Use only disposable isolated Windows lab systems for policy changes. Inspect support and current effective state; export the exact baseline. Audit precedes limited enforcement. Preserve recovery administrator access and demonstrate rollback. Do not apply lab policies on the host workstation. Local prevention must remain functional when Elastic is unavailable. No malware or uncontrolled offensive execution.

Elastic self-managed Basic only. No trial activation, Wazuh dependency, required Active Directory or paid cloud. Azure is a brief optional demonstration; explicit approval of resource scope and cost must precede provisioning. No cloud provisioning code is included.

Never commit secrets, private TLS keys, raw endpoint exports or personal information. Synthetic events must carry commandshield.synthetic=true. Never present synthetic/unit checks as Windows delivery, rule execution or enforcement evidence. Record command, environment, result and NOT RUN checks. No fabricated screenshots, CI results, invitations or sign-offs.

## Required checks

Install requirements-dev.txt in an isolated environment. Run:

```text
python -m unittest discover -s tests -v
python scripts/validate_samples.py
python scripts/validate_repository.py
```

For infrastructure, also run Docker Compose config and the opt-in local stack smoke check as documented. Never print rendered Compose configurations containing credentials. Include actual check outcomes, task/card links, dependencies, limitations and rollback in the PR. Templates and draft specifications remain labelled until tested.
