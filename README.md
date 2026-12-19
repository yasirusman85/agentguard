# AgentGuard

Security scanner for AI agent skills, MCP servers, hooks, and configuration files.

AgentGuard reads local agent setup files and flags prompt injection, credential access, unpinned package execution, dangerous shell commands, wildcard permissions, unvalidated hook input, and hard-coded secrets. It runs locally with no network calls and no API key.

## Quick start

```bash
npm install
npm run build
node dist/src/cli.js scan fixtures/sample-project
```

Once published to npm:

```bash
npx agentguard scan ~/.claude
```

Example output:

```text
AgentGuard v0.1.0  /path/to/project

Files         4 · 1 skills · 1 MCP servers · 2 hooks · 1 config
Findings      7 critical · 9 high · 4 medium · 0 low · 0 info
Risk          F 12/100  skills 40 · mcp 0 · hooks 10 · config 0

[critical] Literal secret in MCP config
        .mcp.json:8  AG_MCP_006
        MCP server filesystem contains a literal credential.
        evidence: env: API_KEY: [redacted]
        fix: Move the credential to an environment variable or secret manager.
```

## What it detects

| Surface | Checks |
| --- | --- |
| Skills | Prompt injection, credential reads, destructive shell, unpinned installs, network calls, hidden instructions, broad writes |
| MCP servers | Unpinned packages, shell wrappers, root filesystem access, network endpoints, auto-approval, literal secrets, wildcard tools |
| Hooks | Dangerous commands, unvalidated input interpolation, wildcard matchers, network exfiltration, secret dumps |
| Config | Permissive permissions, disabled sandbox, literal secrets, auto-approve, wildcard allowlists |

Every finding has a rule id, severity, confidence, file, line, redacted evidence, and a non-destructive fix recommendation.

## Supported inputs

- `SKILL.md`, `skill.yaml`, and files under `skills/` directories
- `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, and JSON with `mcpServers`
- `hooks.json`, `settings.json`, and JSON with a `hooks` object
- `AGENTS.md`, `CLAUDE.md`, `opencode.json`, `codex.toml`, `.env`, and config JSON/YAML/TOML

AgentGuard ignores dependency, build, cache, and git directories.

## Commands

```bash
node dist/src/cli.js scan [path]              # hero command: full scan
node dist/src/cli.js files [path]             # supported file inventory
node dist/src/cli.js skills [path]            # skill findings
node dist/src/cli.js mcp [path]               # MCP findings
node dist/src/cli.js hooks [path]             # hook findings
node dist/src/cli.js config [path]            # config findings
node dist/src/cli.js fix [path]               # fix recommendations
node dist/src/cli.js report [path]            # HTML report
node dist/src/cli.js explain [path]           # risk score
node dist/src/cli.js scan [path] --json       # machine-readable output
node dist/src/cli.js scan [path] --sarif      # SARIF for CI
```

Options:

```text
--json              JSON output
--html              HTML report
--sarif             SARIF 2.1.0 output
--out <file>        Write output to file
--category <name>   Filter to skills, mcp, hooks, or config
--no-color          Disable terminal colors
--help              Show help
--version           Show version
```

## Privacy

AgentGuard is local-first:

- No network calls.
- No API key.
- File contents are analyzed in memory and never written to reports.
- Evidence is normalized and secret values are redacted.
- Findings include paths, line numbers, rule ids, and short redacted snippets only.

## Risk score

Each category starts at 100 and deducts:

- critical: 30
- high: 18
- medium: 9
- low: 3
- info: 1

The overall score is the rounded average of the four category scores. Grades are A (90+), B (80+), C (70+), D (60+), and F (below 60).

## Architecture

```text
src/
  cli.ts              argument parsing and command dispatch
  discovery/          agent file discovery and surface detection
  rules/              rule catalog and finding factory
  analyzers/          skills, mcp, hooks, and config rules
  fixes/              non-destructive recommendations
  reports/            terminal, JSON, HTML, SARIF
  engine.ts           scan orchestration and stats
  types.ts            normalized schema
```

## Development

```bash
npm install
npm run typecheck
npm test
```

See [docs/RULES.md](docs/RULES.md) for the full rule catalog and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance.

## Exit codes

```text
0  no critical or high findings
1  critical or high findings
2  CLI or runtime failure
```

## License

MIT
