# OSINT Agent — Free Intelligence Workbench

A local-first OSINT case-management and collection workbench with optional Supabase-backed cloud persistence.

## Storage modes

- **Local mode (default):** SQLite at `.data/osint_platform.db`.
- **Cloud mode:** Supabase PostgreSQL when both `SUPABASE_URL` and `SUPABASE_SECRET_KEY` are configured. The app fails closed if only one is configured; it does not silently fall back to temporary local storage.
- Existing database function names are retained so the Streamlit workflow can use either backend.
- Case, evidence and finding records cannot be deleted through the database. Audit rows are append-only. This is a safeguard against accidental deletion, not a substitute for independent backups.

## Supabase setup

1. Apply `supabase/schema.sql` to the Supabase project (the integration branch migration is also applied to the linked project).
2. In Streamlit Community Cloud, open **App settings → Secrets** and add:

```toml
SUPABASE_URL = "https://YOUR_PROJECT_REF.supabase.co"
SUPABASE_SECRET_KEY = "YOUR_SERVER_SIDE_SECRET_KEY"
APP_PASSWORD = "USE_A_LONG_UNIQUE_PASSWORD"
```

Use the new Supabase **secret key** (server-side) where available. The legacy `service_role` key is accepted as `SUPABASE_SERVICE_ROLE_KEY` for compatibility. Never use a publishable/anon key for this server-side integration and never commit any secret key or password to GitHub.

3. Redeploy the app. It will show a password screen before connecting to the shared cloud workspace.
4. Test by creating a clearly labelled test case, adding one evidence item and one finding, changing the case status, then exporting the report and audit JSON.

### Security model

- Supabase RLS is enabled on every application table.
- No Data API policies or grants are provided to `anon` or `authenticated`; the app uses a server-side secret key.
- A shared `APP_PASSWORD` protects the Streamlit interface. It is a single shared workspace password, not individual identity, MFA, or role-based access control.
- Do not use this shared-password MVP for confidential client investigations, classified data, or sensitive personal information.
- Keep Supabase backups/PITR enabled where available and export periodic independent backups. A hosted database alone is not an independent backup.

## Existing SQLite data and migration

The cloud migration creates the schema only; it does not invent or overwrite case data. To transfer existing SQLite records, first obtain a copy of `.data/osint_platform.db`, back it up, and compare row counts across all four tables. Do not delete or replace the SQLite file. Import cases first, then evidence/findings/audit while preserving IDs and timestamps; verify counts and relationships before switching production traffic to cloud mode.

Streamlit Community Cloud's local filesystem is not a durable database. Keep a verified offline copy of the SQLite file before changing deployments.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

To use Supabase locally, set the same three variables as environment variables or in your untracked `.streamlit/secrets.toml`.

## Included functionality

- Case management, public webpage collection and domain intelligence.
- Evidence ledger with source URLs, excerpts, timestamps, hashes and verification states.
- Analyst findings linked to evidence IDs.
- Markdown case reports and JSON evidence/audit exports.
- Append-only audit trail and safeguards against record deletion.

## Operational limitations

This remains an MVP, not a certified or production-hardened intelligence system. It has no individual user accounts, per-user data separation, MFA, immutable external evidence archive, or independent backup automation. Human review remains mandatory; collection metadata and similarity results are not proof of attribution.
