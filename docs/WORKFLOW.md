# Contributor workflow

## Access and clean checkout

Accept the GitHub invitation using your own account. GitHub collaborator access and Trello membership are separate. If clone returns 404, record the error privately and ask Omar to verify that exact account's access; do not create a replacement repository. The GitHub connector may be restricted even while an authenticated local GitHub CLI can access the private repository.

```text
git clone https://github.com/ob3mor/Threate-WIN-Hunter.git
cd Threate-WIN-Hunter
git remote -v
git switch main
git pull --ff-only
git switch -c feature/cs-08-rawda
```

Use your own task number and name. Inspect git status before switching and preserve uncommitted work. Read AGENTS.md, docs/ARCHITECTURE.md, docs/verification.md and the full English Trello prompt. Confirm prerequisites by reading their reviewed outputs. Do not count a scaffold or planned acceptance criterion as completed integration.

Current task prompts live in Trello. The validated machine-readable dependency graph and dated access audit are grouped under [.github/project/](../.github/project/README.md); product guides are indexed in [docs/](README.md).

## Implement and check

For 0xBΛRRΛ, run the .NET checks on Windows 11.

~~~powershell
dotnet restore 0xBARRA.sln --locked-mode
dotnet build 0xBARRA.sln --no-restore
dotnet test 0xBARRA.sln --no-build
./packaging/Verify-Console.ps1
~~~

Use the Python checks for the retained CommandShield lab and repository contracts.

```text
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python scripts/validate_samples.py
python scripts/validate_repository.py
git diff --check
```

For local infrastructure, initialize the local secrets, validate Compose and run the live stack checks from docs/local-deployment.md if Docker is available. Windows policies require a disposable VM with baseline export, audit evidence and recovery access. Keep raw sensitive evidence under tests/evidence/private/, which is ignored. Commit only reviewed redacted summaries and safe synthetic fixtures.

## Commit and open a PR

```text
git add <specific-reviewed-files>
git diff --cached --check
git commit -m "CS-08: add process creation audit configuration"
git push -u origin HEAD
gh pr create --base main --title "CS-08: add process creation audit configuration" --body-file pr-description.md
```

If GitHub CLI is unavailable, open the compare link from GitHub after pushing. Use the PR template. Include Trello card, original dependencies, changes, exact commands/results, NOT RUN checks, safe evidence and rollback. Do not put credentials or raw endpoint logs in the PR body.

## Review and merge

Move the card to Review & Testing when changes are reviewable. A peer reviews the implementation and evidence, including legitimate operation and rollback where relevant. Resolve CI failures and comments. Only mark Done when criteria and peer review are satisfied. Use a squash merge, retain the card ID in the commit title and delete the feature branch after merge. Never force push main or use a fake approval.

For the 2026-10-23 delivery, the project leader explicitly delegated assessment and acceptance of completed work to the assistant. The [scoped acceptance record](../tests/evidence/leader-acceptance-2026-10-23.md) documents that delivery-specific exception and unavailable criteria. It does not constitute independent peer review or alter the default workflow for future work.

The empty repository requires an initial main bootstrap. This publication is recorded as unreviewed foundation; follow-up changes use a real PR. Teammates can pull the published baseline while runtime-dependent tasks remain open.

The validate workflow runs on PRs and main pushes, with minimal token permissions. The local-stack workflow runs for PR changes to local infrastructure/tooling and can also be dispatched manually after it is on the default branch. It performs actual container smoke and service-restart checks on a disposable Linux runner. Branch protection/rulesets may require a GitHub plan that supports them for private repositories. Do not claim enforcement from a YAML recommendation: inspect actual settings and record any API error.
