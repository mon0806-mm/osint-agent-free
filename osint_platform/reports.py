
from datetime import datetime, timezone
from .db import get_case, list_evidence, list_findings, list_audit


def build_markdown(cid):
    case = get_case(cid)
    evidence = list_evidence(cid)
    findings = list_findings(cid)
    audit = list_audit(cid)

    lines = [
        f"# Intelligence Case Report: {case['name']}",
        "",
        f"- Case ID: {cid}",
        f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"- Status: {case['status']}",
        f"- Scope: {case['scope'] or 'Not specified'}",
        "",
        "## Objective",
        case["objective"] or "Not specified",
        "",
        "## Key Findings"
    ]

    if not findings:
        lines.append("No findings recorded.")

    for f in findings:
        lines += [
            f"### Finding {f['id']}: {f['claim']}",
            f"- Confidence: {f['confidence']}",
            f"- Verification status: {f['status']}",
            f"- Evidence IDs: {f['evidence_ids'] or 'Not linked'}",
            "",
            f["assessment"],
            ""
        ]

    lines += ["## Evidence Register"]

    if not evidence:
        lines.append("No evidence recorded.")

    for e in evidence:
        lines += [
            f"### E{e['id']} — {e['title']}",
            f"- Type: {e['evidence_type']}",
            f"- Source: {e['source_url'] or 'Not applicable'}",
            f"- Observed: {e['observed_at']}",
            f"- SHA-256: {e['content_hash'] or 'Not recorded'}",
            f"- Source status: {e['source_status']}",
            "",
            e["excerpt"] or "(No excerpt stored)",
            "",
            f"Analyst notes: {e['notes']}",
            ""
        ]

    lines += ["## Audit Trail"]

    for a in audit:
        lines.append(
            f"- {a['created_at']} | {a['action']} | {a['details']}"
        )

    lines += [
        "",
        "## Analytical Caveats",
        "- Automated collection and similarity scores are leads, not conclusions.",
        "- Confidence labels are analyst judgements, not statistical probabilities.",
        "- Verify source context, authenticity, date and relevance before relying on a claim.",
        "- No attribution should be made solely from shared hosting, analytics IDs, wording or domain proximity."
    ]

    return "\n".join(lines)
