import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { startUiServer, startUiServerWithRetry } from "../lib/ui_server.mjs";

function rawHttpRequest(port, reqPath, { method = "GET", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path: reqPath,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

async function withTestServer(fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ps-ui-test-"));
  const vaultPath = path.join(tmpDir, "vault.db");
  const rulesPath = path.join(tmpDir, "static_rules.txt");
  fs.writeFileSync(rulesPath, "THEME:沙盒测试词\n", { encoding: "utf8", mode: 0o600 });

  const magpieDir = path.join(tmpDir, "magpie-cfg");
  fs.mkdirSync(magpieDir, { recursive: true });
  fs.writeFileSync(
    path.join(magpieDir, "settings.json"),
    JSON.stringify({ redact: true, redactPersonal: true }),
    "utf8"
  );
  fs.writeFileSync(
    path.join(magpieDir, "plugins.json"),
    JSON.stringify({ plugins: [{ spec: "/tmp/demo/magpie-privacy-rules" }] }),
    "utf8"
  );

  const cfgPath = path.join(tmpDir, "config.json");
  fs.writeFileSync(
    cfgPath,
    JSON.stringify({
      offline_mode: "static_fallback",
      health_timeout_s: 0.2,
      providers: [
        {
          id: "prov-a",
          name: "Provider A",
          base_url: "http://127.0.0.1:9/v1",
          model: "model-a",
          enabled: true,
          priority: 10,
        },
        {
          id: "prov-b",
          name: "Provider B",
          base_url: "http://127.0.0.1:9/v1",
          model: "model-b",
          enabled: false,
          priority: 20,
        },
      ],
    }),
    { encoding: "utf8", mode: 0o600 }
  );

  const handle = await startUiServer({
    port: 0,
    staticRulesPath: rulesPath,
    magpieConfigDir: magpieDir,
    setPrivacyEnabled: async (enabled) => {
      const settingsPath = path.join(magpieDir, "settings.json");
      const current = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
      const kinds = { ...(current.redactKinds || {}), "plugin:prompt-cloak-privacy:sensitive": enabled };
      if (enabled) {
        current.redact = true;
        current.redactPersonal = true;
      }
      current.redactKinds = kinds;
      fs.writeFileSync(settingsPath, JSON.stringify(current), "utf8");
    },
    cliEnv: {
      PROMPT_SHIELD_CONFIG: cfgPath,
      PROMPT_SHIELD_VAULT_PATH: vaultPath,
      PROMPT_SHIELD_STATIC_RULES: rulesPath,
      PROMPT_SHIELD_HEALTH_TIMEOUT: "0.2",
      PROMPT_SHIELD_LLM_API_KEY: "test-dummy-key",
    },
  });

  try {
    await fn({ handle, tmpDir, vaultPath, rulesPath, cfgPath });
  } finally {
    await handle.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

test("security headers, meta token injection, and Host/Origin/Token enforcement", async () => {
  await withTestServer(async ({ handle }) => {
    const htmlRes = await rawHttpRequest(handle.port, "/");
    assert.equal(htmlRes.status, 200);
    const csp = String(htmlRes.headers["content-security-policy"] || "");
    assert.doesNotMatch(csp, /frame-ancestors/i);
    assert.ok(csp.includes(`http://127.0.0.1:${handle.port}`));
    assert.match(csp, /script-src 'self'/);
    assert.ok(htmlRes.text.includes(`<meta name="shield-ui-token" content="${handle.uiToken}">`));
    assert.doesNotMatch(htmlRes.text, /<script(?![^>]*\bsrc=)/i);

    const optRes = await rawHttpRequest(handle.port, "/api/status", {
      method: "OPTIONS",
      headers: { Origin: "null" },
    });
    assert.equal(optRes.status, 204);
    assert.equal(optRes.headers["access-control-allow-origin"], "null");

    const noToken = await rawHttpRequest(handle.port, "/api/status");
    assert.equal(noToken.status, 403);

    const badToken = await rawHttpRequest(handle.port, "/api/status", {
      headers: { "X-Shield-UI-Token": "wrong-token" },
    });
    assert.equal(badToken.status, 403);

    const badHost = await rawHttpRequest(handle.port, "/api/status", {
      headers: {
        Host: "evil.example:3462",
        "X-Shield-UI-Token": handle.uiToken,
      },
    });
    assert.equal(badHost.status, 403);

    const wrongPortHost = await rawHttpRequest(handle.port, "/api/status", {
      headers: {
        Host: `127.0.0.1:${handle.port + 1}`,
        "X-Shield-UI-Token": handle.uiToken,
      },
    });
    assert.equal(wrongPortHost.status, 403);

    const badOrigin = await rawHttpRequest(handle.port, "/api/status", {
      headers: {
        Origin: "https://evil.example",
        "X-Shield-UI-Token": handle.uiToken,
      },
    });
    assert.equal(badOrigin.status, 403);

    const wrongPortOrigin = await rawHttpRequest(handle.port, "/api/status", {
      headers: {
        Origin: `http://127.0.0.1:${handle.port + 1}`,
        "X-Shield-UI-Token": handle.uiToken,
      },
    });
    assert.equal(wrongPortOrigin.status, 403);

    const badWailsOrigin = await rawHttpRequest(handle.port, "/api/status", {
      headers: {
        Origin: "wails://evil.example",
        "X-Shield-UI-Token": handle.uiToken,
      },
    });
    assert.equal(badWailsOrigin.status, 403);

    const wailsOrigin = await rawHttpRequest(handle.port, "/api/status", {
      headers: {
        Origin: "wails://localhost",
        "X-Shield-UI-Token": handle.uiToken,
      },
    });
    assert.equal(wailsOrigin.status, 200);

    const nonJsonPost = await rawHttpRequest(handle.port, "/api/static-rules", {
      method: "POST",
      headers: {
        "Content-Type": "text/plain",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: "THEME:abc",
    });
    assert.equal(nonJsonPost.status, 415);
  });
});

test("status reports generic providers array, probes all endpoints, and toggles privacy", async () => {
  await withTestServer(async ({ handle, cfgPath }) => {
    const res = await rawHttpRequest(handle.port, "/api/status", {
      headers: { "X-Shield-UI-Token": handle.uiToken },
    });
    assert.equal(res.status, 200);
    const data = JSON.parse(res.text);
    assert.equal(data.ok, true);
    assert.equal(data.effective_mode, "static_fallback");
    assert.equal(data.privacy_rules_status.ready, true);
    assert.equal(data.privacy_rules_status.category_on, true);
    assert.equal(data.providers.length, 2);
    assert.equal(data.providers[0].id, "prov-a");
    assert.equal(typeof data.providers[0].latency_ms, "number");
    assert.equal(typeof data.providers[1].latency_ms, "number");

    // GET & POST /api/providers CRUD, priority reorder, and plaintext key rejection
    const badProv = await rawHttpRequest(handle.port, "/api/providers", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({
        providers: [
          {
            id: "bad",
            name: "Bad",
            base_url: "http://127.0.0.1:8080/v1",
            model: "m",
            api_key_env: "sk-plaintext-not-allowed",
          },
        ],
      }),
    });
    assert.equal(badProv.status, 400);

    const reorderRes = await rawHttpRequest(handle.port, "/api/providers", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({
        offline_mode: "strict_fail_closed",
        providers: [
          {
            id: "prov-b",
            name: "Provider B",
            base_url: "http://127.0.0.1:8082/v1",
            model: "model-b",
            enabled: true,
            priority: 10,
          },
          {
            id: "prov-a",
            name: "Provider A",
            base_url: "http://127.0.0.1:8080/v1",
            model: "model-a",
            enabled: true,
            priority: 20,
          },
        ],
      }),
    });
    assert.equal(reorderRes.status, 200);
    const reordered = JSON.parse(reorderRes.text);
    assert.equal(reordered.providers[0].id, "prov-b");
    assert.equal(reordered.offline_mode, "strict_fail_closed");
    assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);

    // Bidirectional privacy toggle pauses only prompt-cloak-privacy without disabling global redact
    const offRes = await rawHttpRequest(handle.port, "/api/privacy-toggle", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(offRes.status, 200);
    const offData = JSON.parse(offRes.text);
    assert.equal(offData.privacy_rules_status.ready, false);
    assert.equal(offData.privacy_rules_status.category_on, false);
    assert.equal(offData.privacy_rules_status.redact_on, true);

    const onRes = await rawHttpRequest(handle.port, "/api/privacy-toggle", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(onRes.status, 200);
    const onData = JSON.parse(onRes.text);
    assert.equal(onData.privacy_rules_status.ready, true);
    assert.equal(onData.privacy_rules_status.category_on, true);
  });
});

test("vault add/list/reveal/remove keeps plaintext masked on list and bumps epoch", async () => {
  await withTestServer(async ({ handle }) => {
    const secretTerm = "机密测试词条";
    const addRes = await rawHttpRequest(handle.port, "/api/vault/add", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({ term: secretTerm, category: "NAME" }),
    });
    assert.equal(addRes.status, 200);
    const added = JSON.parse(addRes.text);
    assert.equal(added.ok, true);
    assert.match(added.token, /NAME_\d+/);

    const listRes = await rawHttpRequest(handle.port, "/api/vault", {
      headers: { "X-Shield-UI-Token": handle.uiToken },
    });
    assert.equal(listRes.status, 200);
    assert.ok(!listRes.text.includes(secretTerm), "Vault list must never expose plaintext raw terms");
    const listData = JSON.parse(listRes.text);
    assert.equal(listData.total, 1);
    assert.equal(listData.items[0].raw_length, secretTerm.length);

    const revRes = await rawHttpRequest(
      handle.port,
      `/api/vault/reveal?token=${encodeURIComponent(added.token)}`,
      { headers: { "X-Shield-UI-Token": handle.uiToken } }
    );
    assert.equal(revRes.status, 200);
    const revData = JSON.parse(revRes.text);
    assert.equal(revData.raw, secretTerm);

    // Sandbox test uses existing Vault + static rule with zero writes to real Vault
    const statusBefore = JSON.parse(
      (await rawHttpRequest(handle.port, "/api/status", { headers: { "X-Shield-UI-Token": handle.uiToken } })).text
    );
    const sbRes = await rawHttpRequest(handle.port, "/api/test-sanitize", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({
        text: `包含 ${secretTerm} 与 沙盒测试词`,
        offline_mode: "static_fallback",
        sandbox_only: false,
      }),
    });
    assert.equal(sbRes.status, 200);
    const sbData = JSON.parse(sbRes.text);
    assert.equal(sbData.ok, true);
    assert.equal(sbData.sandbox_only, true);
    assert.equal(sbData.roundtrip_exact, true);
    assert.ok(!sbData.sanitized_text.includes(secretTerm));
    assert.ok(!sbData.sanitized_text.includes("沙盒测试词"));

    const bypassRes = await rawHttpRequest(handle.port, "/api/test-sanitize", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({
        text: `直接输入令牌 ${added.token}`,
        offline_mode: "static_fallback",
      }),
    });
    assert.equal(bypassRes.status, 200);
    const bypassData = JSON.parse(bypassRes.text);
    assert.ok(!bypassData.restored_text.includes(secretTerm));

    const statusAfterSandbox = JSON.parse(
      (await rawHttpRequest(handle.port, "/api/status", { headers: { "X-Shield-UI-Token": handle.uiToken } })).text
    );
    assert.equal(statusAfterSandbox.mapping_count, statusBefore.mapping_count);
    assert.equal(statusAfterSandbox.rules_epoch, statusBefore.rules_epoch);

    const rmRes = await rawHttpRequest(handle.port, "/api/vault/remove", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({ target: added.token }),
    });
    assert.equal(rmRes.status, 200);
    const statusAfterRm = JSON.parse(
      (await rawHttpRequest(handle.port, "/api/status", { headers: { "X-Shield-UI-Token": handle.uiToken } })).text
    );
    assert.equal(statusAfterRm.mapping_count, 0);
    assert.ok(statusAfterRm.rules_epoch > statusBefore.rules_epoch);
  });
});

test("static rules endpoint rejects invalid regex without modifying disk and atomically writes valid rules", async () => {
  await withTestServer(async ({ handle, rulesPath }) => {
    const initial = fs.readFileSync(rulesPath, "utf8");

    const badRes = await rawHttpRequest(handle.port, "/api/static-rules", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({ content: "THEME:正常词\nTAG:re:[invalid(\n" }),
    });
    assert.equal(badRes.status, 400);
    const badData = JSON.parse(badRes.text);
    assert.equal(badData.ok, false);
    assert.equal(badData.errors[0].line, 2);
    assert.equal(fs.readFileSync(rulesPath, "utf8"), initial);

    const nextContent = "# updated\nTHEME:新规则词\nTAG:re:DEMO-[0-9]{3}\n";
    const okRes = await rawHttpRequest(handle.port, "/api/static-rules", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shield-UI-Token": handle.uiToken,
      },
      body: JSON.stringify({ content: nextContent }),
    });
    assert.equal(okRes.status, 200);
    const okData = JSON.parse(okRes.text);
    assert.equal(okData.ok, true);
    assert.equal(okData.count, 2);
    assert.equal(fs.readFileSync(rulesPath, "utf8"), nextContent);
    assert.equal(fs.statSync(rulesPath).mode & 0o777, 0o600);

    const getRes = await rawHttpRequest(handle.port, "/api/static-rules", {
      headers: { "X-Shield-UI-Token": handle.uiToken },
    });
    assert.equal(getRes.status, 200);
    const getData = JSON.parse(getRes.text);
    assert.equal(getData.content, nextContent);
    assert.ok(getData.builtin_summary.total > 0);
  });
});

test("startWithHandoverRetry claims port after transient EADDRINUSE during Magpie restart", async () => {
  const holder = http.createServer((_req, res) => res.end("old"));
  await new Promise((resolve) => holder.listen(0, "127.0.0.1", resolve));
  const port = holder.address().port;

  setTimeout(() => holder.close(), 60);
  const handle = await startUiServerWithRetry({
    port,
    retryDelaysMs: [40, 80, 160],
    unrefServer: false,
  });
  try {
    assert.ok(handle, "Expected server handle after handover");
    assert.equal(handle.port, port);
    const res = await rawHttpRequest(port, "/");
    assert.equal(res.status, 200);
  } finally {
    if (handle) await handle.close();
  }
});
