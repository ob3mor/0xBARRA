# WMI investigation

Apply the [shared workflow](README.md) and [H-WMI](../../detection/hunting-hypotheses.md). Candidate Discover KQL pivot: `process.parent.name : "WmiPrvSE.exe"`; constrain host/time and check the mapped parent field exists. This is an ancestry lead, not a complete WMI detection rule.

Match process source record and parent/child identity from 4688/Sysmon 1. Correlate available WMI-Activity provider records with their exact available IDs and data. Request real account/session/network context to determine local versus remote origin. A shell parented by the provider does not authenticate the remote caller. An inventory client without a provider child does not prove the absence of other WMI activity.

Keep WMIC separate from WMI: the client executable is optional, and CIM/PowerShell/API use can occur without it. Sysmon 19/20/21 describe subscription registration; do not use them as proof of every WMI invocation. If persistent subscriptions are discovered, preserve the actual filter/consumer/binding evidence and assess it separately. Approved inventory, endpoint management and monitoring are common benign alternatives.

SYNTHETIC sample decision: WMI-POS-01 models WmiPrvSE.exe launching a harmless PowerShell marker. The example supports a provider-parent hypothesis only. Disposition: needs more evidence; remote origin, management authorization and actual execution are unknown. WMI-NEG-01 models a read-only inventory client. T08 remains NOT RUN until the reviewed query executes successfully on labelled fixtures with both outcomes.
