"""DLP evidence for selected Malaysian RMiT requirements, scoped to the caller's channels."""
import csv
import io

from .store import utcnow


BNM_POLICY = "https://www.bnm.gov.my/media/zkjpfwdh/pd-rmit-sep26.pdf"
CONTROL_FIELDS = ("reference", "topic", "nist_csf_2", "pci_dss_4_0_1",
                  "application_evidence", "institution_review")


def report(svc, allowed):
    policy, stale = svc.policy_service.current()
    channels = []
    mykad_rules = set()
    if policy:
        for channel, settings in policy.channels.items():
            if allowed and channel.value not in allowed:
                continue
            rules = [r for r in policy.rules if r.enabled and channel in r.channels]
            mykad_rules.update(r.id for r in rules if any(
                policy.identifiers[i].spec.get("detector") == "my_mykad" for i in r.identifiers))
            channels.append({"channel": channel.value, "mode": settings.mode, "enabled_rules": len(rules)})

    modes = ", ".join(f"{c['channel']} ({c['mode']}, {c['enabled_rules']} enabled rules)" for c in channels)
    controls = [
        ("Appendix 5 B.1", "Stored personal and transaction data", "PR.DS-01", "3.5.1 (stored PAN)",
         "The PCI report describes the DLP application's PAN evidence settings.",
         "Verify encryption, access and key management across databases, backups and other stores."),
        ("Appendix 5 B.2", "DLP across the three data states", "PR.DS", "12.10.7 (unexpected stored PAN)",
         modes or "No channel settings available in this scope.",
         "Map applications and access points to data in use, in motion and at rest. Test allowed transfers, "
         "blocked transfers and alerts at each applicable point. Check monitor-only and unconnected channels."),
        ("Appendix 5 B.3", "Removal of data from equipment and media", "PR.DS", "",
         "Media sanitisation needs separate operational evidence.",
         "Provide the removal policy, sampled disposal records and verification of sanitisation."),
        ("Appendix 5 B.4", "Discovery, classification and third-party access", "ID.AM", "12.5.2 (CDE scope)",
         f"{len(mykad_rules)} enabled rules reference the MyKad detector in the visible policy scope.",
         "Obtain owner-approved classifications, discovery results, a data inventory and third-party access agreements."),
        ("Appendix 12 11.1.2", "DLP maintenance for designated NCII entities", "PR.DS", "",
         "The channel settings above describe configured policy.",
         "Confirm NCII designation and the scope of Appendix 12. Supply deployment inventory, coverage tests "
         "and maintenance records for the designated environment."),
    ]
    return {"framework": "BNM Risk Management in Technology", "edition": "2026-09-25",
            "generated_at": utcnow(), "source": BNM_POLICY,
            "policy_version": policy.version if policy else None,
            "policy_state": ("unavailable" if not policy else "cached" if stale else "current"),
            "channels": channels,
            "controls": [dict(zip(CONTROL_FIELDS, row)) for row in controls]}


def to_csv(evidence):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    metadata = ("framework", "edition", "generated_at", "source", "policy_state")
    writer.writerow((*metadata, *CONTROL_FIELDS))
    for control in evidence["controls"]:
        writer.writerow([evidence[field] for field in metadata] + [control[field] for field in CONTROL_FIELDS])
    return buf.getvalue()
