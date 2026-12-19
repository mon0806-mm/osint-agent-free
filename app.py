import streamlit as st
import json, re, os, hmac
from osint_platform.db import (init_db, create_case, list_cases, get_case, update_case_status,
    add_evidence, list_evidence, add_finding, list_findings, list_audit, log, storage_mode)
from osint_platform.collectors import (fetch_public_page, domain_rdap, crtsh_lookup,
    wayback_lookup, compare_texts, extract_indicators, CollectionError)
from osint_platform.reports import build_markdown

st.set_page_config(page_title="OSINT Agent | Intelligence Workbench", page_icon="🛰️",
                   layout="wide", initial_sidebar_state="expanded")

# Cloud mode uses a server-side Supabase secret key. Keep the shared workspace
# behind a Streamlit secret password; never expose the database key to visitors.
if storage_mode() == "supabase":
    app_password = os.environ.get("APP_PASSWORD")
    if not app_password:
        try:
            app_password = st.secrets.get("APP_PASSWORD")
        except Exception:
            app_password = None
    if not app_password:
        st.error("Cloud storage is configured, but APP_PASSWORD is missing. Add it to Streamlit secrets before using the shared workspace.")
        st.stop()
    if not st.session_state.get("osint_authenticated", False):
        st.title("🛰️ OSINT AGENT")
        st.caption("Protected investigation workspace")
        entered = st.text_input("Workspace password", type="password")
        if st.button("Unlock workspace", type="primary"):
            if hmac.compare_digest(str(entered), str(app_password)):
                st.session_state["osint_authenticated"] = True
                st.rerun()
            else:
                st.error("Incorrect password.")
        st.stop()

init_db()

st.markdown("""
<style>
.stApp {background: #0b1020;}
[data-testid="stSidebar"] {background: #10182b;}
.block-container {padding-top: 1.5rem; max-width: 1500px;}
.metric-card {background:#141f35;border:1px solid #263754;border-radius:12px;padding:14px;}
.small-muted {color:#9baec8;font-size:0.85rem;}
div[data-testid="stMetric"] {background:#141f35;padding:12px;border-radius:10px;border:1px solid #263754;}
</style>
""", unsafe_allow_html=True)

st.title("🛰️ OSINT AGENT")
st.caption("FREE INTELLIGENCE WORKBENCH  ·  Local-first · Evidence-led · Human-verified")
st.warning("Research only: use public information lawfully. Do not use this platform to target, stalk, dox, identify private individuals, or make unsupported attribution claims.")
st.warning("Cloud workspace: access is protected by one shared password, but there are no individual user accounts or per-user permissions. All authorized users share the same cases. Do not store classified, highly sensitive, or legally restricted material here.")

with st.sidebar:
    st.header("Investigation workspace")
    cases = list_cases()
    if cases:
        labels = {f"#{c['id']} · {c['name']}": c['id'] for c in cases}
        selected = st.selectbox("Active case", list(labels.keys()))
        case_id = labels[selected]
        case = get_case(case_id)
    else:
        case_id = None
        case = None
    st.divider()
    page = st.radio("Modules", ["Overview","Case management","Web collection","Domain intelligence",
                                "Evidence ledger","Findings & assessment","Compare sources","Reports & audit"])
    st.divider()
    st.caption("v2.1 · " + ("Supabase cloud storage" if storage_mode() == "supabase" else "Local SQLite storage"))
    st.caption("Cloud data is stored in your Supabase project; local mode stores data in .data/.")

if page == "Case management":
    st.subheader("Create an investigation")
    with st.form("new_case"):
        name = st.text_input("Case name", placeholder="Example: Public website impersonation review")
        objective = st.text_area("Investigative objective", placeholder="What public-interest question are you trying to answer?")
        scope = st.text_area("Scope and exclusions", placeholder="Public URLs/domains, date range, excluded data, collection boundaries")
        submitted = st.form_submit_button("Create case", type="primary")
    if submitted:
        if not name.strip():
            st.error("A case name is required.")
        else:
            cid = create_case(name, objective, scope)
            st.success(f"Case #{cid} created. Select it in the sidebar.")
            st.rerun()
    if cases:
        st.subheader("Existing cases")
        st.dataframe([dict(x) for x in cases], use_container_width=True, hide_index=True)
        if case:
            status = st.selectbox("Case status", ["Open","On hold","Closed"], index=["Open","On hold","Closed"].index(case["status"]))
            if st.button("Update case status"):
                update_case_status(case_id, status)
                st.success("Status updated.")
                st.rerun()

elif page == "Overview":
    st.subheader("Operational overview")
    if not case:
        st.info("Create your first case in Case management to begin.")
    else:
        ev = list_evidence(case_id); fs = list_findings(case_id); au = list_audit(case_id)
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Evidence records",len(ev))
        c2.metric("Analyst findings",len(fs))
        c3.metric("Audit events",len(au))
        c4.metric("Case status",case["status"])
        st.markdown(f"### {case['name']}")
        st.write(case["objective"] or "No objective recorded.")
        st.caption("Scope: " + (case["scope"] or "Not specified"))
        st.subheader("Recent activity")
        for a in au[:8]:
            st.write(f"**{a['created_at']}** · {a['action']} · {a['details']}")
        st.info("Workflow: define scope → collect public sources → preserve evidence → assess findings → export a report.")

elif page == "Web collection":
    st.subheader("Public web collection")
    if not case:
        st.info("Create or select a case first.")
    else:
        url = st.text_input("Public webpage URL", placeholder="https://example.org")
        if st.button("Fetch and preserve page", type="primary"):
            try:
                result = fetch_public_page(url)
                excerpt = f"Title: {result['title']}\\nDescription: {result['description']}\\n\\n{result['text']}"
                eid = add_evidence(case_id,"Web page",result["title"],result["url"],excerpt,
                    f"HTTP {result['status_code']} · Content-Type: {result['content_type']} · Redirects: {result['redirect_chain']}",
                    "Collected; analyst verification required",result["sha256"])
                log(case_id,"web_collection_completed",f"Evidence E{eid} · {result['url']}")
                st.success(f"Collected and stored as Evidence E{eid}.")
                st.json({k:v for k,v in result.items() if k not in ("text","links")})
                with st.expander("Extracted page text"):
                    st.write(result["text"])
                with st.expander("Outbound links"):
                    st.dataframe(result["links"],use_container_width=True)
            except Exception as e:
                st.error(str(e))
        st.caption("Collection is limited to public HTTP/HTTPS pages, standard ports, bounded response sizes and manually validated redirects. This is a defensive baseline, not a guarantee against every network-level attack.")

elif page == "Domain intelligence":
    st.subheader("Domain intelligence")
    if not case:
        st.info("Create or select a case first.")
    else:
        domain = st.text_input("Domain",placeholder="example.org")
        a,b = st.columns(2)
        with a:
            if st.button("RDAP lookup"):
                try:
                    d = domain_rdap(domain)
                    eid = add_evidence(case_id,"Domain RDAP",f"RDAP: {domain}",d["url"],json.dumps(d,indent=2),
                                       "Public RDAP response; verify registrar/event interpretation","Collected; analyst verification required")
                    st.success(f"Saved as Evidence E{eid}")
                    st.json({k:v for k,v in d.items() if k!="raw"})
                except Exception as e: st.error(str(e))
        with b:
            if st.button("Certificate transparency lookup"):
                try:
                    d = crtsh_lookup(domain)
                    eid = add_evidence(case_id,"Certificate Transparency",f"Certificate hostnames: {domain}",d["url"],
                                       "\\n".join(d["hostnames"]),"Certificate names are infrastructure leads, not proof of common ownership",
                                       "Collected; analyst verification required")
                    st.success(f"Saved {d['count']} hostnames as Evidence E{eid}")
                    st.dataframe([{"hostname":x} for x in d["hostnames"]],use_container_width=True)
                except Exception as e: st.error(str(e))
        st.divider()
        way_url = st.text_input("Wayback target URL",placeholder="https://example.org/page")
        if st.button("Look up archived snapshots"):
            try:
                d=wayback_lookup(way_url)
                rows=d["snapshots"]
                eid=add_evidence(case_id,"Wayback snapshots",f"Archive snapshots: {way_url}",d["api"],
                                 json.dumps(rows,indent=2),"Archive availability does not independently authenticate page content",
                                 "Collected; analyst verification required")
                st.success(f"Saved snapshot index as Evidence E{eid} · {d['count']} rows returned")
                st.dataframe([{"timestamp":x[0],"original":x[1],"status":x[2],"mimetype":x[3]} for x in rows],
                             use_container_width=True)
            except Exception as e: st.error(str(e))

elif page == "Evidence ledger":
    st.subheader("Evidence register")
    if not case:
        st.info("Create or select a case first.")
    else:
        ev=list_evidence(case_id)
        if ev:
            st.dataframe([{"ID":f"E{x['id']}","Type":x["evidence_type"],"Title":x["title"],
                           "Source":x["source_url"],"Observed":x["observed_at"],
                           "Verification":x["source_status"],"SHA-256":x["content_hash"]} for x in ev],
                         use_container_width=True,hide_index=True)
            chosen=st.selectbox("Inspect evidence", [x["id"] for x in ev],format_func=lambda x:f"E{x}")
            item=next(x for x in ev if x["id"]==chosen)
            st.write(item["title"]); st.caption(item["source_url"])
            st.code(item["excerpt"] or "(No excerpt)")
            st.write("Analyst notes:",item["notes"])
        else: st.info("No evidence yet. Use Web collection or Domain intelligence.")
        with st.expander("Manually register external evidence"):
            with st.form("manual_ev"):
                et=st.selectbox("Evidence type",["Web page","Social post (public)","Document","Image/video (public)","Dataset","Other"])
                title=st.text_input("Evidence title")
                src=st.text_input("Source URL")
                excerpt=st.text_area("Verbatim excerpt / observable facts")
                notes=st.text_area("Collection method and analyst notes")
                status=st.selectbox("Verification status",["Unverified","Collected; analyst verification required","Analyst reviewed","Corroborated","Disputed"])
                go=st.form_submit_button("Add evidence")
            if go:
                if title.strip():
                    eid=add_evidence(case_id,et,title,src,excerpt,notes,status)
                    st.success(f"Evidence E{eid} added.")
                    st.rerun()
                else: st.error("Title is required.")

elif page == "Findings & assessment":
    st.subheader("Analyst findings")
    if not case:
        st.info("Create or select a case first.")
    else:
        ev=list_evidence(case_id)
        with st.form("finding"):
            claim=st.text_area("Finding / claim",placeholder="State one precise, testable assessment.")
            assessment=st.text_area("Reasoning and alternative explanations")
            confidence=st.selectbox("Analyst confidence",["Low","Moderate","High"])
            status=st.selectbox("Assessment status",["Unverified","Partially corroborated","Corroborated","Disputed","Rejected"])
            ids=st.text_input("Supporting evidence IDs",placeholder="e.g. 1,3,5")
            go=st.form_submit_button("Record finding",type="primary")
        if go:
            if claim.strip():
                valid={str(x["id"]) for x in ev}
                requested={x.strip().lstrip("Ee") for x in ids.split(",") if x.strip()}
                unknown=requested-valid
                if unknown: st.error("Unknown evidence IDs: "+", ".join(sorted(unknown)))
                else:
                    fid=add_finding(case_id,claim,assessment,confidence,status,",".join(sorted(requested)))
                    st.success(f"Finding F{fid} recorded.")
                    st.rerun()
            else: st.error("A finding is required.")
        st.divider()
        for f in list_findings(case_id):
            with st.expander(f"F{f['id']} · {f['claim']} · {f['confidence']} confidence"):
                st.write(f["assessment"])
                st.caption(f"Status: {f['status']} · Evidence: {f['evidence_ids'] or 'None linked'}")

elif page == "Compare sources":
    st.subheader("Compare collected public pages")
    if not case:
        st.info("Create or select a case first.")
    else:
        ev=[x for x in list_evidence(case_id) if x["evidence_type"]=="Web page"]
        if len(ev)<2:
            st.info("Collect at least two webpages first.")
        else:
            opts={f"E{x['id']} · {x['title']}":x for x in ev}
            left,right=st.columns(2)
            with left: la=st.selectbox("Source A",list(opts.keys()),key="left")
            with right: lb=st.selectbox("Source B",list(opts.keys()),index=1,key="right")
            if st.button("Compare text"):
                if la==lb: st.error("Choose two different evidence records.")
                else:
                    a=opts[la]["excerpt"]; b=opts[lb]["excerpt"]
                    result=compare_texts(a,b)
                    st.metric("Token Jaccard similarity",f"{result['token_jaccard']:.1%}")
                    st.metric("Sequence similarity",f"{result['sequence_similarity']:.1%}")
                    st.write("Shared terms:",", ".join(result["shared_terms"]))
                    st.warning(result["caveat"])
                    log(case_id,"sources_compared",f"{la} vs {lb}; Jaccard={result['token_jaccard']}")
                    eid=add_evidence(case_id,"Analytical comparison",f"Comparison: {la} vs {lb}","",
                                     json.dumps(result,indent=2),result["caveat"],"Analyst-generated")
                    st.success(f"Comparison saved as Evidence E{eid}.")

elif page == "Reports & audit":
    st.subheader("Reports and audit trail")
    if not case:
        st.info("Create or select a case first.")
    else:
        report=build_markdown(case_id)
        st.download_button("Download case report (.md)",report,
                           file_name=f"case_{case_id}_intelligence_report.md",mime="text/markdown")
        st.download_button("Download evidence register (.json)",
                           json.dumps([dict(x) for x in list_evidence(case_id)],indent=2),
                           file_name=f"case_{case_id}_evidence.json",mime="application/json")
        st.download_button("Download audit trail (.json)",
                           json.dumps([dict(x) for x in list_audit(case_id)],indent=2),
                           file_name=f"case_{case_id}_audit.json",mime="application/json")
        st.markdown(report)
        st.caption("Reports preserve the analyst's recorded assessment. They do not convert unverified collection into confirmed intelligence.")
