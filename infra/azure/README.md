# Optional Azure demonstration: cost gate

The local deployment is sufficient. This repository includes no cloud provisioning automation and has created no Azure resources.

Only consider Azure after the local lab is validated. Propose the exact subscription, region, available VM SKU, resource scope and a capped total cost including compute, disks, network/IP and egress. Verify current pricing and student-credit eligibility from the user's account and official sources. Obtain explicit user approval of that proposal before resource creation. Credit availability and budget alerts do not enforce a spending cap.

If approved, reuse the pinned Basic stack through private TLS access and keep Windows prevention local. Keep an offline fallback. Verify deallocation and residual disk/network charges. Destructive cleanup of retained resources requires an explicit decision. CS-32/33/34 remain optional and cost-gated.
