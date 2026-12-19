# Prompt-Cloak

**Zero-proxy, zero-model-switching local semantic redaction & reversible token cloaking for AI coding agents.**

Prompt-Cloak detects sensitive terms, private project names, or content-policy-triggering phrases **locally before anything leaves your machine**, replaces them with neutral placeholders, and restores them seamlessly when tool calls or streaming model responses return.

## Architecture (Two Orthogonal Capabilities)

1. **Static Rules Engine (Deterministic & Zero-Latency)**
   - Uses `~/.config/prompt-shield/static_rules.txt` (literal keywords + regex) and your local SQLite WAL Vault (`~/.local/share/prompt-shield/vault.db`, `0600`).
   - Can run completely standalone (`"providers": []`), or serve as the automatic fallback when all semantic providers are unreachable (`"offline_mode": "static_fallback"`), or block outbound traffic (`"offline_mode": "strict_fail_closed"`).
2. **Multi-Provider Semantic Detector Failover Chain (`providers[]`)**
   - Configure **0 to N** OpenAI-compatible detector providers (local GPU `llama-server`, Ollama, vLLM, lightweight NAS CPU ONNX service, etc.) with explicit `priority` ordering.
   - Requests automatically fail over `#1 → #2 → #3…` on unreachable endpoints, timeouts, HTTP errors, or malformed JSON responses, with per-provider concurrency locks and 15-second cooldown caching.
   - Legacy single-node config keys remain backward-compatible when `"providers"` is omitted.
3. **Native Agent Integrations (Zero Standalone Proxy)**
   - **Magpie Global Privacy Rules Plugin (`magpie-privacy-rules/`)**: Hooks directly into Magpie's core Go redaction pipeline (`magpie.privacyRules` / `pf-serve`), transparently protecting ordinary models across `/v1/chat/completions`, `/v1/responses`, and `/v1/messages` with hot-reloaded `config.json`.
   - **Magpie Sidebar Visual Console (`magpie-page/`)**: Manage detector providers (add, edit, delete, enable/disable, reorder priority), toggle Magpie global redaction, run isolated zero-pollution sandbox tests, inspect masked Vault entries (15s auto-re-mask), and edit regex-validated static rules.
   - **Antigravity Native Plugin (`.agents/plugins/prompt-shield/`)**: Protects direct official Antigravity sessions (`PostToolUse` redaction, `PreToolUse` restoration & destructive-command confirmation, `PreInvocation` pre-send block).

## Quick Start

### 1. Configure Detector Providers & Static Rules

Copy [config.example.json](config.example.json) to `~/.config/prompt-shield/config.json` and customize your `providers` list (or set `"providers": []` for pure static mode):

```sh
mkdir -p ~/.config/prompt-shield
cp config.example.json ~/.config/prompt-shield/config.json
chmod 600 ~/.config/prompt-shield/config.json
```

If a provider requires an API key, set `api_key_env` to an environment variable name (never store plaintext keys in `config.json`).

Add custom offline keywords or regexes in `~/.config/prompt-shield/static_rules.txt`:

```text
# Format: CATEGORY:literal  or  CATEGORY:re:regex
THEME:my-private-codename
TAG:re:INTERNAL-[0-9]{4}
```

### 2. Install CLI & Plugins

```sh
# Optional: expose CLI in ~/.local/bin
mkdir -p ~/.local/bin
ln -sf "$(pwd)/bin/prompt-shield" ~/.local/bin/prompt-shield

# Inspect all detector providers and Vault health
prompt-shield status --probe-all

# Inspect or manage dictionary entries (shared across Magpie & Antigravity)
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
