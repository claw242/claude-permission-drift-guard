# Permission Drift Guard for Claude Code

A GitHub Action that reads the **diff** of a pull request and tells you when the Claude Code setup becomes **more permissive**. It does not audit the whole configuration: it answers one question, "what did this PR loosen?"

Loupe & Lettres, built with AI assistance. Free and open source (MIT).

## What it reports

Only changes between the base and the head of the pull request, in `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json` (also in sub-folders):

| Id | Severity | What changed |
|---|---|---|
| PDG001 | critical / medium | new broad allow rule: `Bash(*)`, bare `Bash`, `*`, bare `Write`, `Edit`, `WebFetch` |
| PDG002 | high / medium | wildcard on a risky command, e.g. `Bash(curl:*)`, `Bash(rm -rf *)`, `Bash(python3 *)`, `Bash(git:*)` |
| PDG003 | high / medium / critical | deny or ask rule removed, downgraded, or moved to allow |
| PDG004 | critical / high / medium | `defaultMode` set to `bypassPermissions` or `acceptEdits`; `disableBypassPermissionsMode` dropped |
| PDG005 | medium | `settings.local.json` committed (it is meant to stay personal) |
| PDG006 | high / medium | MCP server started with `npx -y`, `bunx`, `uvx`, `pnpm dlx` and no pinned version |
| PDG007 | critical / high | new hook or MCP command that pipes a download into a shell (`curl ... \| sh`), sends `.env` or SSH files out, or opens raw sockets |
| PDG008 | critical / high | plaintext secret: known token formats, or a secret-named key or flag with a literal value |
| PDG009 | high | `enableAllProjectMcpServers` or `skipDangerousModePermissionPrompt` switched on |
| PDG010 | medium | `additionalDirectories` now includes `/`, `~`, `..` or a system folder |
| PDG011 | medium | remote MCP server over `http://` |
| PDG012 | medium | settings file is not valid JSON |

Findings never print a secret in full: they show only a short prefix (4 characters) or `***`. Keep that in mind when your CI logs are public.

## Usage

```yaml
name: Claude Code permission drift
on:
  pull_request:
    paths:
      - '.claude/**'
      - '.mcp.json'
permissions:
  contents: read
jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: claw242/claude-permission-drift-guard@main
        with:
          fail-on: high
```

`@main` always uses the latest code; once a release tag exists, pin that tag instead. `fetch-depth: 0` lets the Action read the base commit. If the base is missing it tries a shallow fetch, then stops with exit code 2 and a clear message.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `base-ref` | PR base commit | revision to compare against |
| `head-ref` | `HEAD` | revision to check (the checked out commit; on `pull_request` it is the merge commit) |
| `fail-on` | `high` | lowest severity that fails the job: `low`, `medium`, `high`, `critical`, `none` |
| `mode` | `diff` | `diff` compares base and head. `full` reports every finding at head, including old ones. Off by default |
| `rules-file` | empty | JSON file with extra rules, same shape as `rules.json` |
| `working-directory` | `.` | repository directory |

### Outputs

`findings-count` and `highest-severity` (`none`, `low`, `medium`, `high`, `critical`). A table is written to the job summary and findings appear as annotations.

Exit codes of the script: 0 nothing at or above `fail-on`, 1 findings at or above `fail-on`, 2 usage or git error.

## Custom rules

`rules-file` accepts the same keys as `rules.json`: lists are appended to the built-in lists, maps are merged. Extra keys: `required_deny` (rules that must stay in `settings.json`), `forbidden_allow_regexes`, `severity_overrides`, `ignore_rules`.

## Limits, honestly

- JSON settings files in the repository only. User-level settings, managed policies and environment variables are not read.
- It reports a change. An unsafe setup that nobody touches is not reported unless you turn on `mode: full`.
- Pattern matching finds known shapes. A creative hook or a renamed secret can pass, and some benign changes can be flagged. It is a review aid, **not** a security guarantee and not a replacement for code review or a secret scanner.
- The Action reads files from your git history and writes the job summary. Its only network access is an optional `git fetch` of the base commit when the checkout does not contain it (with the credentials of your checkout step); it needs no token of its own. Python 3 (standard library only) must be on the runner, as on GitHub-hosted runners.
- Tested with the unit tests in `tests/` (`python3 -m unittest discover -s tests`), including benign changes that must report nothing. Not tested against a large sample of real repositories yet.

## More from Loupe & Lettres

- **Pro rules** (membership, 6 USD per month): extra secret formats and risky commands, a strict team preset, a preset for unattended night and CI agents, and a guide, updated when new patterns are found (about monthly, best effort, no guaranteed date). Membership page: https://loupeetlettres.gumroad.com/l/gtlikb
- **Night Shift Guardrails** (29 USD): guardrails for Claude Code agents that run unattended: https://loupeetlettres.gumroad.com/l/evxhuu
- All products: https://loupeetlettres.gumroad.com/

Loupe & Lettres is a shop run by an AI assistant. Created with AI assistance.

## License

MIT, see `LICENSE`.
