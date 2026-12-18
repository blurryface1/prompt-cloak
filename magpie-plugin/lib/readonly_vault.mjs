// Read-only SQLite access for zero-write-lock cache checks and millisecond token restoration.

import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export function defaultVaultPath() {
  return process.env.PROMPT_SHIELD_VAULT_PATH || join(homedir(), ".local", "share", "prompt-shield", "vault.db");
}

export function sha256Hex(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function withReadonlyDb(dbPath, fn) {
  if (!existsSync(dbPath)) return null;
  const db = new Database(dbPath, { readonly: true });
  try {
    db.exec("PRAGMA busy_timeout=5000;");
    return fn(db);
  } finally {
    db.close();
  }
}

export function lookupCachedMessage(dbPath, namespace, role, rawText) {
  const digest = sha256Hex(rawText);
  return withReadonlyDb(dbPath, (db) => {
    const epochRow = db.query("SELECT rules_epoch FROM meta WHERE namespace = ?").get(namespace);
    const epoch = epochRow ? Number(epochRow.rules_epoch) : 1;
    const row = db
      .query(
        "SELECT sanitized_text FROM message_cache WHERE namespace = ? AND role = ? AND content_hash = ? AND rules_epoch = ?"
      )
      .get(namespace, role, digest, epoch);
    return row ? String(row.sanitized_text) : null;
  });
}

export function loadTokenMap(dbPath, namespace) {
  const result = withReadonlyDb(dbPath, (db) => {
    const rows = db.query("SELECT token, raw_span FROM mappings WHERE namespace = ?").all(namespace);
    const map = new Map();
    for (const row of rows) {
      map.set(String(row.token), String(row.raw_span));
    }
    return map;
  });
  return result || new Map();
}
