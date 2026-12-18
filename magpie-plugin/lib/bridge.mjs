// Single-writer bridge delegating cache-miss sanitization to the authoritative Python core.

import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const LIB_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_CLI = resolve(LIB_DIR, "..", "..", "bin", "prompt-shield");

export class ShieldBlockedError extends Error {
  constructor(code, message, status = 503) {
    super(message);
    this.name = "ShieldBlockedError";
    this.code = code;
    this.status = status;
  }
}

export function resolveCliBin() {
  if (process.env.PROMPT_SHIELD_BIN && existsSync(process.env.PROMPT_SHIELD_BIN)) {
    return process.env.PROMPT_SHIELD_BIN;
  }
  if (existsSync(REPO_CLI)) {
    return REPO_CLI;
  }
  return join(homedir(), ".local", "bin", "prompt-shield");
}

export async function sanitizeBatchViaCore(
  items,
  { namespace = "default", offlineMode = "static_fallback", fallbackMacLlm = false, strictBlacklist = true, signal } = {}
) {
  if (!items.length) {
    return { items: [], degraded: false };
  }
  const cliBin = resolveCliBin();
  const payload = JSON.stringify({
    namespace,
    offline_mode: offlineMode,
    fallback_mac_llm: fallbackMacLlm,
    strict_blacklist: strictBlacklist,
    items,
  });

  const proc = Bun.spawn([cliBin, "sanitize-json"], {
    stdin: new Response(payload),
    stdout: "pipe",
    stderr: "pipe",
    env: process.env,
  });

  const onAbort = () => {
    try {
      proc.kill();
    } catch {}
  };
  if (signal) {
    if (signal.aborted) {
      onAbort();
      throw new ShieldBlockedError("aborted", "Client disconnected during redaction", 499);
    }
    signal.addEventListener("abort", onAbort, { once: true });
  }

  try {
    const [stdoutText, exitCode] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
    let parsed = null;
    try {
      parsed = JSON.parse(stdoutText.trim());
    } catch {
      throw new ShieldBlockedError(
        "core_invalid_output",
        `Prompt-Shield core returned invalid JSON (exit=${exitCode})`,
        503
      );
    }
    if (exitCode !== 0 || !parsed?.ok) {
      throw new ShieldBlockedError(
        parsed?.code || "fail_closed_redaction_blocked",
        parsed?.message || "Outbound request blocked by Prompt-Shield",
        503
      );
    }
    return {
      items: Array.isArray(parsed.items) ? parsed.items : [],
      degraded: Boolean(parsed.degraded),
    };
  } finally {
    if (signal) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}
