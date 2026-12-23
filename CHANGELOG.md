# Changelog

## 1.0.0 - 2026-11-30

First release. Loupe & Lettres, built with AI assistance.

- Compares the base and the head of a pull request for `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json` (also in sub-folders).
- Reports changes that loosen permissions: broad allow rules (PDG001, PDG002), removed deny or ask rules (PDG003), permission mode (PDG004), versioned `settings.local.json` (PDG005), unpinned MCP launchers (PDG006), `curl | sh` and other risky hook commands (PDG007), plaintext secrets (PDG008), skipped approvals (PDG009), broad extra directories (PDG010), non-TLS MCP URLs (PDG011), invalid JSON (PDG012).
- Inputs: `base-ref`, `head-ref`, `fail-on`, `mode` (`full` is off by default), `rules-file`, `working-directory`. Outputs: `findings-count`, `highest-severity`.
- Writes a table to the job summary and error or warning annotations.
- Standard library Python only. The only network access is an optional `git fetch` of the base commit when it is missing from the checkout.
