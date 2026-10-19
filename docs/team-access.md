# Team access audit

Observed through the authenticated project tools during foundation setup:

| Service | Account/member | Observed role or state |
|---|---|---|
| Trello | Omar Barakat | admin |
| Trello | Rawda almostafa | admin |
| Trello | Hager Mohamed | admin |
| Trello | arwakhamis41 | admin |
| Trello | mariam mohammed | admin |
| GitHub | ob3mor | admin |
| GitHub | mariammo-14 | write |
| GitHub | Rawdaahmed611 | write |
| GitHub | arwagalal416-droid | write |
| GitHub | one existing pending invitation | write; invitee login absent in API response |

These are observed states, not invitations sent by this execution. The pending invitation cannot be mapped to a teammate from its missing login alone. Do not assume Hager's access or identity. All Trello teammates currently have admin rather than ordinary member roles; no role was changed during this audit.

Each teammate still needs to demonstrate their own clone/pull and feature-branch push/PR. The owner account's access cannot prove theirs. CS-00 remains incomplete until all four confirmations and any role decisions are reviewed.

The GitHub connector authenticated as ob3mor but returned 404 for the exact private repository. The local authenticated GitHub CLI, also ob3mor, successfully read the same repository and reported admin/push access. This is a connector access discrepancy, not evidence the repository is absent. No alternate repository was written.
