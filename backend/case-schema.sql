-- Apply only to the separate private editorial case database.
CREATE TABLE IF NOT EXISTS vault_config (id INTEGER PRIMARY KEY CHECK(id=1), salt TEXT NOT NULL, verifier TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vault_people (id TEXT PRIMARY KEY, encrypted TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vault_cases (id TEXT PRIMARY KEY, person_id TEXT NOT NULL REFERENCES vault_people(id), encrypted TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS vault_cases_person ON vault_cases(person_id);
CREATE TABLE IF NOT EXISTS vault_entries (id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES vault_cases(id), encrypted TEXT NOT NULL, has_file INTEGER NOT NULL DEFAULT 0, byte_size INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS vault_entries_case ON vault_entries(case_id);
CREATE TABLE IF NOT EXISTS vault_file_parts (entry_id TEXT NOT NULL REFERENCES vault_entries(id) ON DELETE CASCADE, part INTEGER NOT NULL, cipher TEXT NOT NULL, PRIMARY KEY(entry_id,part));
CREATE TRIGGER IF NOT EXISTS vault_attachment_quota BEFORE UPDATE OF byte_size ON vault_entries WHEN NEW.byte_size>OLD.byte_size AND (SELECT COALESCE(SUM(byte_size),0) FROM vault_entries)+NEW.byte_size-OLD.byte_size>209715200 BEGIN SELECT RAISE(ABORT,'vault_attachment_quota'); END;
