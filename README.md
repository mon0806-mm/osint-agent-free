# OSINT Agent — Free Intelligence Workbench (v2.0)

A local-first, open-source OSINT case-management and collection workbench. Built as a practical next step for the original `osint-agent-free` project.

## What is included

- Case management with objectives, scope, status and local SQLite storage.
- Public webpage collection with bounded responses, manual redirect validation, timestamps and SHA-256 content hashes.
- Domain RDAP lookup through the public RDAP bootstrap service.
- Certificate Transparency hostname discovery through crt.sh.
- Internet Archive CDX snapshot lookup.
- Text similarity comparison for collected webpages.
- Evidence ledger with source URLs, excerpts, timestamps, hashes and analyst verification states.
- Analyst-authored findings linked to evidence IDs.
- Markdown case reports and JSON evidence/audit exports.
- Local audit trail for key actions.

## Free stack

Python, Streamlit, SQLite, Requests, BeautifulSoup, RDAP, crt.sh and Internet Archive. No API keys or paid services are required. Network-based collection requires an internet connection. The interface and case database run locally.

## Windows quick start

1. Install Python 3.10 or newer.
2. Extract this ZIP.
3. Double-click `run_windows.bat`.
4. Streamlit opens the local workbench in your browser.

Or run manually:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

## macOS / Linux

```bash
chmod +x run_mac_linux.sh
./run_mac_linux.sh
```

## Local data

Cases and evidence are stored in `.data/osint_platform.db` in the project directory. Keep backups of this file. Do not put sensitive case material in public repositories.

## Cloud deployment warning

This MVP has no authentication or per-user data separation. If deployed as a shared/public app, users share the same SQLite workspace. Do not enter confidential, personal, client, or operationally sensitive investigation data. Streamlit Community Cloud local files are not a durable database; case records may be lost on restarts or redeployments. Use this deployment as a demonstration until authentication, isolated storage, backups, and production security controls are implemented.

## Security notes — read before operational use

This is a functional MVP, not a certified or production-hardened intelligence system.

- Collection is restricted to HTTP/HTTPS, a short list of ports, public DNS/IP results, bounded response sizes and manually checked redirects.
- DNS is checked before requests, but this implementation does not pin the validated IP at the transport layer. It should not be exposed as a public URL-fetching service or used against untrusted user-submitted URLs at scale.
- Public services can rate-limit, change schemas, return incomplete results or become unavailable.
- The platform does not authenticate source identity, prove ownership, establish coordination, or automatically verify claims.
- Similarity, shared identifiers, certificate hostnames and registration data are investigative leads, not proof of common control or attribution.
- No private-account access, credential collection, exploit scanning, stealth, malware, doxxing or personal targeting functionality is included.
- Human review is mandatory before a finding is treated as intelligence.

## Recommended next hardening steps

1. Add transport-level DNS pinning and isolated outbound collection.
2. Add source snapshots with immutable object storage and signed manifests.
3. Add per-source provenance, excerpt offsets and analyst review history.
4. Add regression tests for redirects, DNS rebinding, malformed responses and hostile HTML.
5. Add optional local Ollama summarization only after evidence is preserved; model output must remain clearly labelled as AI-generated.
6. Add authentication and role-based access before any multi-user deployment.

## Tests

```bash
pip install pytest
pytest -q
```

## License

MIT. Review the licenses and terms of every external source before use.
