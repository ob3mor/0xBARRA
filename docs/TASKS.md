# Task index and dependency ordering

The Trello cards contain the complete English agent prompts. Preserve the original priorities and dependencies. This is a dependency graph, not a calendar. CS-35 publishes the repository; CS-36 establishes the contribution and CI path. Other contributors need repository access plus the prerequisites in their cards.

| Task | Owner | Priority | Dependencies | Card |
|---|---|---|---|---|
| CS-00: Verify team access | Omar | P0 | None | [Open](https://trello.com/c/5XGYedeS) |
| CS-01: Define scope and success criteria | Omar | P0 | None | [Open](https://trello.com/c/k8mn2Pfe) |
| CS-02: Define architecture and integration contracts | Omar | P0 | CS-01 | [Open](https://trello.com/c/t3wlfFAw) |
| CS-03: Prepare isolated Windows lab | Rawda | P0 | CS-01 | [Open](https://trello.com/c/dXzd3lFS) |
| CS-04: Prepare Local Group Policy baseline | Hager | P0 | CS-03 | [Open](https://trello.com/c/h2uDveO4) |
| CS-05: Build secure local Elastic Basic stack | Omar | P0 | CS-01, CS-03 | [Open](https://trello.com/c/QmeRRr6C) |
| CS-06: Define hunting hypotheses and ATT&CK mapping | Arwa | P1 | CS-01 | [Open](https://trello.com/c/5RZhWnci) |
| CS-07: Build QA matrix and evidence contract | Mariam | P0 | CS-01 | [Open](https://trello.com/c/tvXcOPG0) |
| CS-08: Enable process creation telemetry (4688) | Rawda | P0 | CS-03, CS-04 | [Open](https://trello.com/c/jQBNLPfy) |
| CS-09: Enable PowerShell script block telemetry | Rawda | P0 | CS-03, CS-04 | [Open](https://trello.com/c/wkF4tCOj) |
| CS-10: Configure Sysmon | Rawda | P0 | CS-03 | [Open](https://trello.com/c/5o3kut6B) |
| CS-11: Build read-only policy inspector | Rawda | P1 | CS-08, CS-09 | [Open](https://trello.com/c/VBA8HxhH) |
| CS-12: Onboard Windows event collection | Omar | P0 | CS-03, CS-05, CS-08, CS-09 | [Open](https://trello.com/c/YyuUFKys) |
| CS-13: Configure Elastic Windows integrations | Arwa | P0 | CS-08, CS-09, CS-10, CS-12 | [Open](https://trello.com/c/iE7IvQeK) |
| CS-14: Prepare AppLocker AuditOnly policy | Hager | P0 | CS-04 | [Open](https://trello.com/c/5Fj0SN8n) |
| CS-15: Prepare Defender ASR Audit policy | Hager | P0 | CS-04 | [Open](https://trello.com/c/9ktb6d9B) |
| CS-16: Validate ECS data quality | Mariam | P1 | CS-13 | [Open](https://trello.com/c/kFRLWJYU) |
| CS-17: Implement PowerShell detection | Arwa | P1 | CS-13, CS-16 | [Open](https://trello.com/c/s0b1Is0R) |
| CS-18: Implement CMD detection | Arwa | P1 | CS-13, CS-16 | [Open](https://trello.com/c/kedILuUi) |
| CS-19: Implement WMI and PsExec detections | Arwa | P1 | CS-13, CS-16 | [Open](https://trello.com/c/2mkadCON) |
| CS-20: Build Kibana investigation dashboard | Omar | P1 | CS-13, CS-17, CS-18, CS-19 | [Open](https://trello.com/c/twEAUvgL) |
| CS-21: Validate limited lab enforcement | Hager | P0 | CS-14, CS-15, CS-07 | [Open](https://trello.com/c/Yg4qWkP1) |
| CS-22: Collect policy audit and block events | Rawda | P1 | CS-13, CS-21 | [Open](https://trello.com/c/WCyr1MCU) |
| CS-23: Define Elastic RBAC and network controls | Omar | P1 | CS-05, CS-12, CS-13 | [Open](https://trello.com/c/pzNelCJA) |
| CS-24: Write investigation playbooks | Mariam | P1 | CS-17, CS-18, CS-19 | [Open](https://trello.com/c/92gD93qv) |
| CS-25: Execute detection and prevention QA | Mariam | P0 | CS-21, CS-22, CS-24 | [Open](https://trello.com/c/F9G195Ur) |
| CS-26: Tune false positives | Arwa | P1 | CS-25 | [Open](https://trello.com/c/WFrI0N27) |
| CS-27: Measure local performance and outage behavior | Mariam | P2 | CS-13, CS-25 | [Open](https://trello.com/c/w5FZeLmh) |
| CS-28: Verify Windows policy rollback | Hager | P0 | CS-21, CS-25 | [Open](https://trello.com/c/MI83FYRX) |
| CS-29: Assemble QA evidence and sign-off | Mariam | P1 | CS-25, CS-26, CS-27, CS-28 | [Open](https://trello.com/c/Wq3JfDVv) |
| CS-30: Maintain README and installation guide | Omar | P0 | CS-20, CS-23, CS-29 | [Open](https://trello.com/c/0psjQFVg) |
| CS-31: Prepare local demonstration | Omar | P1 | CS-20, CS-26, CS-29, CS-30 | [Open](https://trello.com/c/laBdyB5y) |
| CS-32: Decide optional Azure demo scope and cost | Omar | P1 | CS-05 | [Open](https://trello.com/c/nG1nddWI) |
| CS-33: Run optional approved Azure demo | Omar | P2 | CS-05, CS-13, CS-23, CS-32, CS-34 | [Open](https://trello.com/c/Rb7e9IGa) |
| CS-34: Validate optional Azure deployment | Omar | P0 | CS-05, CS-12, CS-13, CS-17, CS-32 | [Open](https://trello.com/c/cqpo4tyR) |
| CS-35: Publish foundation to the exact repository | Omar | P0 | None | [Open](https://trello.com/c/tfFtjHLS) |
| CS-36: Set up contributor PR workflow and CI | Omar | P0 | CS-35 | [Open](https://trello.com/c/oOfcMJHh) |

## Execution order

1. Establish access and publish foundation: CS-00, CS-35, CS-36, CS-01 and CS-02.
2. Prepare lab, policy baseline, hypotheses and QA contract: CS-03, CS-04, CS-05, CS-06 and CS-07.
3. Build telemetry and audit policies once their prerequisites are reviewed: CS-08 through CS-16.
4. Integrate detections, dashboards, limited enforcement, RBAC and playbooks: CS-17 through CS-24.
5. Execute QA, tune, measure, prove rollback and assemble evidence: CS-25 through CS-29.
6. Update final installation and local demonstration: CS-30 and CS-31.
7. CS-32 through CS-34 are optional Azure work, always gated by explicit cost/scope approval.

Foundation publication does not mean downstream Windows or Elastic integration is complete. Cards with runtime acceptance criteria remain open until real evidence exists. A documentation draft may be reviewed while live validation is still blocked.
