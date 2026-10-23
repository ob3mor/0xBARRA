# Optional Azure demonstration: cost gate

The local deployment is sufficient. This repository includes no cloud provisioning automation and has created no Azure resources.

Only consider Azure after the local lab is validated. Propose the exact subscription, region, available VM SKU, resource scope and a capped total cost including compute, disks, network/IP and egress. Verify current pricing and student-credit eligibility from the user's account and official sources. Obtain explicit user approval of that proposal before resource creation. Credit availability and budget alerts do not enforce a spending cap.

If approved, reuse the pinned Basic stack through private TLS access and keep Windows prevention local. Keep an offline fallback. Verify deallocation and residual disk/network charges. Destructive cleanup of retained resources requires an explicit decision. CS-32/33/34 remain optional and cost-gated.

## Current scope decision — 2026-10-23

The owner selected GitHub-hosted runners for the remaining project execution and requested clearly documented environment limits. The implementation remains local/ephemeral Basic only. Azure deployment is deferred: no subscription, region, SKU, resource scope or cost cap has been approved. CS-32 records that decision; CS-33/34 stay optional and blocked by the explicit cost gate. No pricing estimate or student-credit eligibility is invented when no cloud deployment is requested.
