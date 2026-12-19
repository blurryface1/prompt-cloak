# Prompt-Cloak

**Zero-proxy, zero-model-switching local semantic redaction & reversible token cloaking for AI coding agents.**

Prompt-Cloak detects sensitive terms, private project names, or content-policy-triggering phrases **locally before anything leaves your machine**, replaces them with neutral placeholders, and restores them seamlessly when tool calls or streaming model responses return — without running a standalone proxy daemon or forcing you to switch to special wrapper models.

## Architecture

- **Shared Python Core (`src/prompt_shield/`, CLI `prompt-shield`)**:
  - Single-writer SQLite WAL Vault (`~/.local/share/prompt-shield/vault.db`, `0600`) with deterministic token allocation, namespace isolation, and `rules_epoch` cache invalidation.
  - **3-tier automatic fallback** (keeps working even when your GPU desktop is powered off):
    1. Primary local OpenAI-compatible LLM (e.g. LAN GPU `llama-server` / Ollama on `:8080`, `qwen3-vl-8b` or any JSON-schema-capable local model).
    2. Optional secondary semantic fallback (`fallback_llm_enabled` / `fallback_llm_url`, e.g. a 24/7 NAS CPU ONNX semantic detector on `:8082` or local Mac LLM on `:8081`).
    3. Default offline static fallback (`static_fallback`) using `~/.config/prompt-shield/static_rules.txt` + historical Vault dictionary, or optional strict `strict_fail_closed` blocking.
- **Magpie Native Global Privacy Rules Plugin (`magpie-privacy-rules/`)**:
  - Integrates directly into Magpie's core Go redaction pipeline (`magpie.privacyRules` / `pf-serve` binary protocol), running alongside Magpie's built-in secret/PII detector (`astrlink-guard`).
  - **Zero model switching**: works transparently across ordinary models routed through Magpie (`/v1/chat/completions`, `/v1/responses`, `/v1/messages`, streaming SSE & `tool_calls`), with native 20K LRU caching and Fail-Closed blocking on `status=1`.
- **Magpie Native Sidebar Console (`magpie-page/`)**:
  - Adds a **Prompt Shield** visual control panel in Magpie's sidebar (auto-managed loopback service on port `3462`, light/dark theme synced, `Host`/`Origin`/per-boot `X-Shield-UI-Token` hardened):
    - Live primary/fallback node health & latency probes + Magpie `privacyRules` status
    - Zero-pollution isolated sandbox tester (temp SQLite snapshot)
    - Masked-by-default Vault manager (15-second auto-re-mask on reveal)
    - Line-by-line regex-validated static rules editor with atomic `0600` writes
- **Antigravity Native Plugin (`.agents/plugins/prompt-shield/`)**:
  - Protects direct official Antigravity sessions (no OAuth proxying): `PostToolUse` redacts tool outputs in place, `PreToolUse` restores nested arguments and downgrades destructive commands to `ask`, and `PreInvocation` blocks unsanitized sensitive user input before sending.

## Quick Start

### 1. Configure your local detector & static rules

Copy [config.example.json](config.example.json) to `~/.config/prompt-shield/config.json` and point `windows_llm_url` / `fallback_llm_url` to your local or LAN OpenAI-compatible endpoints:

```sh
mkdir -p ~/.config/prompt-shield
cp config.example.json ~/.config/prompt-shield/config.json
chmod 600 ~/.config/prompt-shield/config.json
```

If your local LLM requires an API key, export `PROMPT_SHIELD_LLM_API_KEY` (or configure `secrets_bin` to fetch it dynamically without storing plaintext keys in config files).

Add custom offline fallback keywords or regexes in `~/.config/prompt-shield/static_rules.txt`:

```text
# Format: CATEGORY:literal  or  CATEGORY:re:regex
THEME:my-private-codename
TAG:re:INTERNAL-[0-9]{4}
```

### 2. Install CLI & plugins

```sh
# Optional: expose CLI in ~/.local/bin
mkdir -p ~/.local/bin
ln -sf "$(pwd)/bin/prompt-shield" ~/.local/bin/prompt-shield

# Verify local nodes and Vault status
prompt-shield status --probe-all

# Manage deterministic dictionary entries (shared across Magpie & Antigravity)
prompt-shield dict add "my-private-codename" --category THEME
prompt-shield dict list

# Mount Magpie global privacyRules plugin + Sidebar Console (one-time)
magpie plugin add ./magpie-privacy-rules
magpie settings set redactPersonal on
magpie plugin add ./magpie-page

# Validate Antigravity plugin
agy plugin validate --strict .agents/plugins/prompt-shield
```

## Running Tests

```sh
PYTHONPATH=src python3 -W default -m unittest discover -s tests -v
node --test magpie-page/tests/ui_server.test.mjs
```

## License

[MIT](LICENSE)
