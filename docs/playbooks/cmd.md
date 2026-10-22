# CMD investigation

Apply the [shared workflow](README.md) and [H-CMD](../../detection/hunting-hypotheses.md). Candidate Discover KQL pivot: `process.name : "cmd.exe"`; scope to the actual host and time before comparing parents. Query syntax/data-view mapping still require installed-stack verification.

Find source Security 4688 or Sysmon 1, verify command/parent and source record identity, then reconstruct children using entity IDs or host/PID/time. Read shell operators as text. Do not paste a collected command into a terminal. Compare interactive explorer ancestry against document apps, service processes and scheduled automation. An office parent deserves review but may be an approved macro or installer.

Check the exact user, session, authorized job and executable paths. Look for additional evidence outside this project's baseline before concluding theft, network activity or persistence. Escalate unexplained shell launch with corroborating unauthorized behavior. If only the parent name is available, record the weaker linkage and ask for process provenance. An absent command line limits the conclusion.

SYNTHETIC sample decision: CMD-NEG-01 is explorer.exe spawning `cmd.exe /c echo COMMANDSHIELD_BENIGN`. The fixture contains a harmless marker and an ordinary parent; it is a suitable benign QA control. Disposition: benign design example, with no real endpoint or approval claimed. CMD-POS-01 changes the parent to winword.exe and needs contextual investigation. T07 requires successful real rule execution proving the intended distinction before recording a negative result.
