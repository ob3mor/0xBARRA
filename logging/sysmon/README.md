# Sysmon validation — Rawda, CS-10

The implementation in `windows/logging/Invoke-TelemetryLab.ps1` downloads Microsoft's Sysinternals distribution, requires valid Microsoft Authenticode identity and records the actual SHA-256. No binary is committed. Future downloads may differ: use that invocation's signature/hash rather than copying an older claim.

The installed binary's `-s` schema output is decoded as UTF-16LE or UTF-8. XML uses the schema actually returned (4.91 on the observed runner). Minimal process creation logging and lab-scoped registry logging are installed. Broader deployment requires configuration/noise review.

A successful source check requires an actual GUID-matched Event 1. Parent names are retained from original EventData; absent fields remain gaps. A registry event was not generated, so registry runtime coverage is not claimed.

One 29.6-second controlled sample saw nine total process events and three marker process events. This is not a production noise baseline. Check current telemetry-summary.json for the actual window/counts.

Finally, the script uninstalls only its fresh service. A preexisting Sysmon installation causes refusal instead of replacement. Inspect uninstall and baseline restoration results. See [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
