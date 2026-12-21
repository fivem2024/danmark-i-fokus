# Danmark i Fokus – Cloudflare Worker
Backend with server-side access control, D1 database and editor accounts. Deploy from this directory. The DB binding must be named DB. Apply schema.sql to the new database only; never reset an active DB.

Configure Cloudflare Worker Secrets:
- OWNER_SETUP_CODE: a unique random one-time code of at least 24 characters. Use the same code during the first owner login. Setup refuses any further owner registration after the owner has been created.
- PASSWORD_PEPPER: a separate randomly generated secret with at least 32 characters. Keep this value permanently; changing it invalidates existing passwords. Never commit secrets to GitHub.

Set backend-config.json at the repository root to the exact HTTPS Worker origin (no trailing slash). It contains no secrets. Rebuild the website from source/ for future UI changes (do not overwrite existing backend-config.json).

Private case archive: CASE_DB is the separate EU D1 database. Attachments are client-encrypted and temporarily stored in base64 parts in D1 (up to 5 MiB per file; 200 MiB combined encrypted binary size, before base64 overhead). The quota is enforced transactionally; a later R2 migration must preserve the encrypted payload and IDs. No public file URLs. This is not a substitute for secure independent backups or a security review.
