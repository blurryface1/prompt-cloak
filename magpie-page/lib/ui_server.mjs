import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PAGE_DIR = path.resolve(__dirname, "..", "page");
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const DEFAULT_CLI_PATH = path.join(REPO_ROOT, "bin", "prompt-shield");

const MAX_BODY_BYTES = 256 * 1024;
const CLI_TIMEOUT_MS = 60_000;
const PRIVACY_CATEGORY_ID = "plugin:prompt-cloak-privacy:sensitive";
const VALID_CATEGORIES = new Set(["THEME", "STYLE", "ROLE", "SCENE", "TAG", "NAME", "MISC"]);
const ALLOWED_WAILS_ORIGINS = new Set(["wails://localhost", "wails://wails.localhost"]);
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

const STATIC_ASSETS = {
  "/app.css": { file: "app.css", type: "text/css; charset=utf-8" },
  "/app.js": { file: "app.js", type: "application/javascript; charset=utf-8" },
  "/icon.svg": { file: "icon.svg", type: "image/svg+xml" },
};

function resolveCliPath(customCliPath) {
  if (customCliPath) return customCliPath;
  if (process.env.PROMPT_SHIELD_CLI) return process.env.PROMPT_SHIELD_CLI;
  if (fs.existsSync(DEFAULT_CLI_PATH)) return DEFAULT_CLI_PATH;
  return path.join(os.homedir(), ".local", "bin", "prompt-shield");
}

function expandHome(rawPath) {
  if (!rawPath) return "";
  if (rawPath.startsWith("~/")) {
    return path.join(os.homedir(), rawPath.slice(2));
  }
  return rawPath;
}

function isAllowedHost(hostHeader, expectedPort) {
  if (!hostHeader || typeof hostHeader !== "string") return false;
  const trimmed = hostHeader.trim().toLowerCase();
  const allowed = new Set([
    `127.0.0.1:${expectedPort}`,
    `localhost:${expectedPort}`,
    `[::1]:${expectedPort}`,
  ]);
  if (expectedPort === 80) {
    allowed.add("127.0.0.1");
    allowed.add("localhost");
    allowed.add("[::1]");
  }
  return allowed.has(trimmed);
}

function isAllowedOrigin(originHeader, expectedPort) {
  if (originHeader === undefined || originHeader === "") return true;
  const trimmed = String(originHeader).trim().toLowerCase();
  if (trimmed === "null" || ALLOWED_WAILS_ORIGINS.has(trimmed)) return true;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" || !LOOPBACK_HOSTS.has(parsed.hostname)) return false;
    const originPort = parsed.port ? Number(parsed.port) : 80;
    return originPort === expectedPort;
  } catch {
    return false;
  }
}

function tokensEqual(expected, received) {
  if (typeof received !== "string" || received.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected, "utf8"), Buffer.from(received, "utf8"));
}

function buildCspHeader(port) {
  const loop = port ? `http://127.0.0.1:${port} http://localhost:${port}` : "";
  return [
    `default-src 'self' data: ${loop}`,
    `script-src 'self' ${loop}`,
    `style-src 'self' 'unsafe-inline' ${loop}`,
    `connect-src 'self' ${loop}`,
    `img-src 'self' data: ${loop}`,
    "object-src 'none'",
    "base-uri 'none'",
  ]
    .map((s) => s.trim())
    .join("; ");
}

function corsHeaders(req, expectedPort) {
  const origin = req?.headers?.origin;
  const base = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Shield-UI-Token",
    Vary: "Origin",
  };
  if (origin === undefined || origin === "" || String(origin).trim().toLowerCase() === "null") {
    return { ...base, "Access-Control-Allow-Origin": "null" };
  }
  if (isAllowedOrigin(origin, expectedPort)) {
    return { ...base, "Access-Control-Allow-Origin": String(origin).trim() };
  }
  return base;
}

function baseHeaders(contentType, ctx, req) {
  return {
    "Content-Type": contentType,
    "Content-Security-Policy": buildCspHeader(ctx?.port),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...(req ? corsHeaders(req, ctx?.port) : {}),
  };
}

function sendJson(res, statusCode, payload, ctx, req) {
  res.writeHead(statusCode, baseHeaders("application/json; charset=utf-8", ctx, req));
  res.end(JSON.stringify(payload));
}

function sendText(res, statusCode, text, contentType = "text/plain; charset=utf-8", ctx = null, req = null) {
  res.writeHead(statusCode, baseHeaders(contentType, ctx, req));
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const contentType = String(req.headers["content-type"] || "").toLowerCase();
    if (!contentType.startsWith("application/json")) {
      reject(Object.assign(new Error("Content-Type must be application/json"), { statusCode: 415 }));
      return;
    }
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(Object.assign(new Error("Request body too large"), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(Object.assign(new Error("JSON payload must be an object"), { statusCode: 400 }));
          return;
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function runCli(cliPath, args, stdinText, extraEnv) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, ...(extraEnv || {}) };
    const child = execFile(
      cliPath,
      args,
      { env, timeout: CLI_TIMEOUT_MS, maxBuffer: 4 * 1024 * 1024 },
      (error, stdout, stderr) => {
        const code = error && typeof error.code === "number" ? error.code : error ? 1 : 0;
        resolve({ code, stdout: String(stdout || ""), stderr: String(stderr || "") });
      }
    );
    child.on("error", reject);
    if (stdinText !== undefined && stdinText !== null) child.stdin.write(stdinText);
    child.stdin.end();
  });
}

function parseJsonOutput(stdout) {
  try {
    return JSON.parse(stdout);
  } catch {
    return null;
  }
}

function computeEffectiveMode(statusData) {
  if (statusData?.backend?.active_provider_id) return "provider_active";
  if (statusData?.offline_mode === "strict_fail_closed") return "strict_blocked";
  return "static_fallback";
}

function atomicWritePrivateFile(targetPath, content) {
  const parent = path.dirname(targetPath);
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  const rand = crypto.randomBytes(6).toString("hex");
  const tmpPath = `${targetPath}.tmp.${process.pid}.${rand}`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file.
    }
    throw err;
  }
}

function checkAntigravityPlugin() {
  return [
    path.join(REPO_ROOT, ".agents", "plugins", "prompt-shield", "plugin.json"),
    path.join(os.homedir(), ".gemini", "plugins", "prompt-shield", "plugin.json"),
  ].some((p) => fs.existsSync(p));
}

function readJsonFileSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function resolveMagpieBin() {
  if (process.env.MAGPIE_BIN) return process.env.MAGPIE_BIN;
  const localBin = path.join(os.homedir(), ".local", "bin", "magpie");
  if (fs.existsSync(localBin)) return localBin;
  return "magpie";
}

function checkMagpiePrivacyRulesStatus(magpieConfigDir) {
  const baseDir = magpieConfigDir || path.join(os.homedir(), ".config", "magpie");
  const settings = readJsonFileSafe(path.join(baseDir, "settings.json")) || {};
  const pluginsDoc = readJsonFileSafe(path.join(baseDir, "plugins.json")) || {};
  const plugins = Array.isArray(pluginsDoc.plugins) ? pluginsDoc.plugins : [];
  const installed = plugins.some(
    (entry) =>
      entry &&
      !entry.off &&
      typeof entry.spec === "string" &&
      entry.spec.includes("magpie-privacy-rules")
  );
  const redactOn = Boolean(settings.redact);
  const redactPersonalOn = Boolean(settings.redactPersonal);
  const kinds = settings.redactKinds && typeof settings.redactKinds === "object" ? settings.redactKinds : {};
  const categoryOn = kinds[PRIVACY_CATEGORY_ID] !== false;
  return {
    plugin_installed: installed,
    redact_on: redactOn,
    redact_personal_on: redactPersonalOn,
    category_on: categoryOn,
    category_id: PRIVACY_CATEGORY_ID,
    ready: installed && redactOn && redactPersonalOn && categoryOn,
  };
}

async function applyMagpiePrivacyToggle(enabled, magpieConfigDir) {
  const baseDir = magpieConfigDir || path.join(os.homedir(), ".config", "magpie");
  const settings = readJsonFileSafe(path.join(baseDir, "settings.json")) || {};
  const existingKinds =
    settings.redactKinds && typeof settings.redactKinds === "object" ? { ...settings.redactKinds } : {};
  existingKinds[PRIVACY_CATEGORY_ID] = Boolean(enabled);

  const magpieBin = resolveMagpieBin();
  if (enabled) {
    const r1 = await runCli(magpieBin, ["settings", "set", "redact", "on"], null, null);
    if (r1.code !== 0) throw new Error("Failed to enable Magpie redact setting");
    const r2 = await runCli(magpieBin, ["settings", "set", "redactPersonal", "on"], null, null);
    if (r2.code !== 0) throw new Error("Failed to enable Magpie redactPersonal setting");
  }
  const r3 = await runCli(
    magpieBin,
    ["settings", "set", "redactKinds", JSON.stringify(existingKinds)],
    null,
    null
  );
  if (r3.code !== 0) throw new Error("Failed to update Magpie redactKinds setting");
}

function touchPrivacyStamp() {
  const stampPath = path.join(REPO_ROOT, "magpie-privacy-rules", "epoch.stamp");
  try {
    if (fs.existsSync(path.dirname(stampPath))) {
      fs.writeFileSync(stampPath, `${Date.now()}\n`, "utf8");
    }
  } catch {
    // Best-effort cache stamp bump.
  }
}

async function resolveAuthoritativeRulesPath(ctx) {
  if (ctx.staticRulesPath) return ctx.staticRulesPath;
  const probe = await runCli(ctx.cliPath, ["validate-rules"], "", ctx.cliEnv);
  const parsed = parseJsonOutput(probe.stdout);
  if (parsed && typeof parsed.static_rules_path === "string" && parsed.static_rules_path) {
    return expandHome(parsed.static_rules_path);
  }
  return path.join(os.homedir(), ".config", "prompt-shield", "static_rules.txt");
}

async function handleStatus(ctx, reqUrl, res) {
  const ns = (reqUrl.searchParams.get("namespace") || "default").trim() || "default";
  const result = await runCli(ctx.cliPath, ["status", "--probe-all", "--namespace", ns], null, ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    sendJson(res, 502, { ok: false, error: "Unable to parse prompt-shield status output" });
    return;
  }
  const providers = Array.isArray(parsed.backend?.providers) ? parsed.backend.providers : [];
  sendJson(res, 200, {
    ok: true,
    namespace: parsed.namespace,
    offline_mode: parsed.offline_mode,
    health_timeout_s: parsed.health_timeout_s,
    strict_blacklist: parsed.strict_blacklist,
    mapping_count: parsed.mapping_count,
    rules_epoch: parsed.rules_epoch,
    static_rules_path: parsed.static_rules_path,
    backend: parsed.backend,
    providers,
    active_provider_id: parsed.backend?.active_provider_id || null,
    effective_mode: computeEffectiveMode(parsed),
    antigravity_plugin_present: checkAntigravityPlugin(),
    privacy_rules_status: checkMagpiePrivacyRulesStatus(ctx.magpieConfigDir),
  });
}

async function handleProvidersGet(ctx, res) {
  const result = await runCli(ctx.cliPath, ["config", "get"], null, ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (result.code !== 0 || !parsed || !parsed.ok) {
    sendJson(res, 502, { ok: false, error: "Failed to read detector providers configuration" });
    return;
  }
  sendJson(res, 200, parsed);
}

async function handleProvidersPost(ctx, req, res) {
  const body = await readJsonBody(req);
  const payload = {};
  if ("providers" in body) payload.providers = body.providers;
  if ("offline_mode" in body) payload.offline_mode = body.offline_mode;
  if ("health_timeout_s" in body) payload.health_timeout_s = body.health_timeout_s;
  if ("strict_blacklist" in body) payload.strict_blacklist = body.strict_blacklist;

  const result = await runCli(ctx.cliPath, ["config", "set"], JSON.stringify(payload), ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    sendJson(res, 502, { ok: false, error: "Failed to update providers configuration" });
    return;
  }
  if (!parsed.ok) {
    sendJson(res, result.code === 2 || result.code === 4 ? 400 : 500, parsed);
    return;
  }
  touchPrivacyStamp();
  sendJson(res, 200, parsed);
}

async function handleTestSanitize(ctx, req, res) {
  const body = await readJsonBody(req);
  if (typeof body.text !== "string") {
    sendJson(res, 400, { ok: false, error: "Missing text string" });
    return;
  }
  const payload = {
    text: body.text,
    namespace: typeof body.namespace === "string" && body.namespace.trim() ? body.namespace.trim() : "default",
    sandbox_only: true,
  };
  if (typeof body.offline_mode === "string") payload.offline_mode = body.offline_mode;
  if (typeof body.strict_blacklist === "boolean") payload.strict_blacklist = body.strict_blacklist;

  const result = await runCli(ctx.cliPath, ["test-sanitize"], JSON.stringify(payload), ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    sendJson(res, 502, { ok: false, error: "Invalid response from test-sanitize" });
    return;
  }
  sendJson(res, parsed.ok ? 200 : result.code === 2 ? 400 : 503, parsed);
}

async function handleVaultList(ctx, reqUrl, res) {
  const ns = (reqUrl.searchParams.get("namespace") || "default").trim() || "default";
  const category = (reqUrl.searchParams.get("category") || "").trim().toUpperCase();
  const source = (reqUrl.searchParams.get("source") || "").trim().toLowerCase();
  const query = (reqUrl.searchParams.get("q") || "").trim().toLowerCase();

  const result = await runCli(ctx.cliPath, ["dict", "--namespace", ns, "list"], null, ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (result.code !== 0 || !parsed) {
    sendJson(res, 502, { ok: false, error: "Failed to read vault list" });
    return;
  }
  let items = Array.isArray(parsed.items) ? parsed.items : [];
  if (category) items = items.filter((item) => item.category === category);
  if (source) items = items.filter((item) => String(item.source || "").toLowerCase() === source);
  if (query) items = items.filter((item) => String(item.token || "").toLowerCase().includes(query));

  sendJson(res, 200, {
    ok: true,
    namespace: ns,
    total: parsed.count ?? items.length,
    filtered_count: items.length,
    items: items.map((item) => ({
      token: item.token,
      category: item.category,
      source: item.source,
      raw_length: item.raw_length ?? 0,
    })),
  });
}

async function handleVaultReveal(ctx, reqUrl, res) {
  const ns = (reqUrl.searchParams.get("namespace") || "default").trim() || "default";
  const token = (reqUrl.searchParams.get("token") || "").trim();
  if (!token) {
    sendJson(res, 400, { ok: false, error: "Missing token parameter" });
    return;
  }
  const result = await runCli(ctx.cliPath, ["dict", "--namespace", ns, "reveal", token], null, ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    sendJson(res, 502, { ok: false, error: "Failed to reveal token" });
    return;
  }
  sendJson(res, parsed.found ? 200 : 404, parsed.found ? { ok: true, ...parsed } : { ok: false, found: false, error: "Token not found" });
}

async function handleVaultAdd(ctx, req, res) {
  const body = await readJsonBody(req);
  const term = typeof body.term === "string" ? body.term.trim() : "";
  const category = String(body.category || "MISC").trim().toUpperCase();
  const ns = typeof body.namespace === "string" && body.namespace.trim() ? body.namespace.trim() : "default";
  if (!term || !VALID_CATEGORIES.has(category)) {
    sendJson(res, 400, { ok: false, error: !term ? "Term must be non-empty" : "Unsupported category" });
    return;
  }
  const result = await runCli(
    ctx.cliPath,
    ["dict", "--namespace", ns, "add", "--category", category, "--stdin"],
    term,
    ctx.cliEnv
  );
  const parsed = parseJsonOutput(result.stdout);
  if (result.code !== 0 || !parsed) {
    sendJson(res, 500, { ok: false, error: "Failed to add vault entry" });
    return;
  }
  sendJson(res, 200, { ok: true, token: parsed.added, category: parsed.category });
}

async function handleVaultRemove(ctx, req, res) {
  const body = await readJsonBody(req);
  const target = typeof body.target === "string" ? body.target.trim() : "";
  const ns = typeof body.namespace === "string" && body.namespace.trim() ? body.namespace.trim() : "default";
  if (!target) {
    sendJson(res, 400, { ok: false, error: "Target must be non-empty" });
    return;
  }
  const result = await runCli(ctx.cliPath, ["dict", "--namespace", ns, "rm", "--stdin"], target, ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    sendJson(res, 500, { ok: false, error: "Failed to remove vault entry" });
    return;
  }
  sendJson(res, parsed.removed ? 200 : 404, { ok: Boolean(parsed.removed), removed: Boolean(parsed.removed) });
}

async function handleStaticRulesGet(ctx, res) {
  const rulesPath = await resolveAuthoritativeRulesPath(ctx);
  const exists = fs.existsSync(rulesPath);
  const content = exists ? fs.readFileSync(rulesPath, "utf8") : "";
  const result = await runCli(ctx.cliPath, ["validate-rules"], content, ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    sendJson(res, 502, { ok: false, error: "Failed to inspect static rules" });
    return;
  }
  sendJson(res, 200, {
    ok: true,
    path: rulesPath,
    exists,
    content,
    valid: Boolean(parsed.ok),
    count: parsed.count ?? 0,
    errors: parsed.errors ?? [],
    builtin_summary: parsed.builtin_summary ?? {},
  });
}

async function handleStaticRulesPost(ctx, req, res) {
  const body = await readJsonBody(req);
  if (typeof body.content !== "string") {
    sendJson(res, 400, { ok: false, error: "Missing content string" });
    return;
  }
  const dryRun = body.validate_only === true;
  const result = await runCli(ctx.cliPath, ["validate-rules"], body.content, ctx.cliEnv);
  const parsed = parseJsonOutput(result.stdout);
  if (!parsed) {
    sendJson(res, 502, { ok: false, error: "Validation engine failed" });
    return;
  }
  if (!parsed.ok) {
    sendJson(res, 400, { ok: false, valid: false, count: parsed.count ?? 0, errors: parsed.errors ?? [] });
    return;
  }
  const rulesPath = ctx.staticRulesPath || expandHome(parsed.static_rules_path || "");
  if (!dryRun) {
    atomicWritePrivateFile(rulesPath, body.content);
    touchPrivacyStamp();
  }
  sendJson(res, 200, { ok: true, valid: true, saved: !dryRun, count: parsed.count ?? 0, path: rulesPath });
}

async function handlePrivacyToggle(ctx, req, res) {
  const body = await readJsonBody(req);
  if (typeof body.enabled !== "boolean") {
    sendJson(res, 400, { ok: false, error: "Missing boolean enabled field" });
    return;
  }
  if (ctx.setPrivacyEnabled) {
    await ctx.setPrivacyEnabled(body.enabled);
  } else {
    await applyMagpiePrivacyToggle(body.enabled, ctx.magpieConfigDir);
  }
  const status = checkMagpiePrivacyRulesStatus(ctx.magpieConfigDir);
  sendJson(res, 200, { ok: true, enabled: body.enabled, privacy_rules_status: status });
}

async function dispatchApi(ctx, req, reqUrl, res) {
  if (!tokensEqual(ctx.uiToken, req.headers["x-shield-ui-token"])) {
    sendJson(res, 403, { ok: false, error: "Invalid or missing UI token" });
    return;
  }
  const key = `${req.method} ${reqUrl.pathname}`;
  const routes = {
    "GET /api/status": () => handleStatus(ctx, reqUrl, res),
    "GET /api/providers": () => handleProvidersGet(ctx, res),
    "POST /api/providers": () => handleProvidersPost(ctx, req, res),
    "POST /api/privacy-toggle": () => handlePrivacyToggle(ctx, req, res),
    "POST /api/test-sanitize": () => handleTestSanitize(ctx, req, res),
    "GET /api/vault": () => handleVaultList(ctx, reqUrl, res),
    "GET /api/vault/reveal": () => handleVaultReveal(ctx, reqUrl, res),
    "POST /api/vault/add": () => handleVaultAdd(ctx, req, res),
    "POST /api/vault/remove": () => handleVaultRemove(ctx, req, res),
    "GET /api/static-rules": () => handleStaticRulesGet(ctx, res),
    "POST /api/static-rules": () => handleStaticRulesPost(ctx, req, res),
  };
  const handler = routes[key];
  if (!handler) {
    sendJson(res, 404, { ok: false, error: "API route not found" });
    return;
  }
  await handler();
}

function createRequestHandler(ctx) {
  return async (req, res) => {
    const replyJson = (code, payload) => sendJson(res, code, payload, ctx, req);
    try {
      if (!isAllowedHost(req.headers.host, ctx.port)) {
        replyJson(403, { ok: false, error: "Forbidden host" });
        return;
      }
      if (!isAllowedOrigin(req.headers.origin, ctx.port)) {
        replyJson(403, { ok: false, error: "Forbidden origin" });
        return;
      }
      if (req.method === "OPTIONS") {
        res.writeHead(204, baseHeaders("text/plain; charset=utf-8", ctx, req));
        res.end();
        return;
      }
      // Attach CORS & dynamic port CSP headers to every response from handlers.
      const origWriteHead = res.writeHead.bind(res);
      res.writeHead = (statusCode, headers) => {
        const merged = {
          ...baseHeaders(headers?.["Content-Type"] || "application/json; charset=utf-8", ctx, req),
          ...(headers || {}),
          "Content-Security-Policy": buildCspHeader(ctx.port),
          ...corsHeaders(req, ctx.port),
        };
        return origWriteHead(statusCode, merged);
      };

      const reqUrl = new URL(req.url || "/", `http://${req.headers.host}`);
      const pathname = reqUrl.pathname;

      if ((req.method === "GET" || req.method === "HEAD") && (pathname === "/" || pathname === "/app.html")) {
        const rawHtml = fs.readFileSync(path.join(PAGE_DIR, "app.html"), "utf8");
        const injected = rawHtml.replace(
          "<!--SHIELD_META_TOKEN-->",
          `<meta name="shield-ui-token" content="${ctx.uiToken}">`
        );
        if (req.method === "HEAD") {
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          res.end();
          return;
        }
        sendText(res, 200, injected, "text/html; charset=utf-8", ctx, req);
        return;
      }
      if (req.method === "GET" && STATIC_ASSETS[pathname]) {
        const asset = STATIC_ASSETS[pathname];
        sendText(res, 200, fs.readFileSync(path.join(PAGE_DIR, asset.file), "utf8"), asset.type, ctx, req);
        return;
      }
      if (pathname.startsWith("/api/")) {
        await dispatchApi(ctx, req, reqUrl, res);
        return;
      }
      sendText(res, 404, "Not found", "text/plain; charset=utf-8", ctx, req);
    } catch (err) {
      const status = err && typeof err.statusCode === "number" ? err.statusCode : 500;
      replyJson(status, { ok: false, error: status >= 500 ? "Internal UI service error" : err.message });
    }
  };
}

export async function startUiServer(options = {}) {
  const port = options.port ?? 3462;
  const uiToken = options.uiToken || crypto.randomBytes(32).toString("hex");
  const cliPath = resolveCliPath(options.cliPath);
  const staticRulesPath = options.staticRulesPath ? expandHome(options.staticRulesPath) : null;
  const cliEnv = { ...(options.cliEnv || {}) };
  if (staticRulesPath && !cliEnv.PROMPT_SHIELD_STATIC_RULES) {
    cliEnv.PROMPT_SHIELD_STATIC_RULES = staticRulesPath;
  }

  const ctx = {
    port,
    uiToken,
    cliPath,
    cliEnv,
    staticRulesPath,
    magpieConfigDir: options.magpieConfigDir || null,
    getProviderOptions: options.getProviderOptions || null,
    setPrivacyEnabled: options.setPrivacyEnabled || null,
  };
  const server = http.createServer(createRequestHandler(ctx));

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  if (options.unrefServer) server.unref();
  const addr = server.address();
  ctx.port = typeof addr === "object" && addr ? addr.port : port;

  return {
    port: ctx.port,
    uiToken,
    server,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

export async function startUiServerWithRetry(options = {}) {
  const delays = options.retryDelaysMs || [200, 400, 800, 1500, 2500, 4000, 6000];
  try {
    return await startUiServer(options);
  } catch (err) {
    if (!err || err.code !== "EADDRINUSE") {
      throw err;
    }
  }
  for (const delay of delays) {
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, delay);
      if (options.unrefTimers && typeof timer.unref === "function") timer.unref();
    });
    try {
      return await startUiServer(options);
    } catch (err) {
      if (!err || err.code !== "EADDRINUSE") {
        throw err;
      }
    }
  }
  return null;
}
