<h1 align="center">AgentGuard</h1>

<p align="center"><em>Your agent's setup has a back door. Find it before it finds you.</em></p>

<p align="center">
  <a href="https://github.com/yasirusman85/agentguard/actions/workflows/ci.yml"><img src="https://github.com/yasirusman85/agentguard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-MIT-111111?style=flat-square" alt="MIT license">
  <img src="https://img.shields.io/badge/node-%3E%3D20-111111?style=flat-square" alt="Node 20 or newer">
  <img src="https://img.shields.io/badge/runtime_deps-0-111111?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/github/stars/yasirusman85/agentguard?style=flat-square&color=111111&label=stars" alt="GitHub stars">
</p>

<p align="center"><strong>Scans AI agent skills, MCP servers, hooks, and config files for dangerous patterns.<br><sub>Local-first. No API key. No network calls. Zero runtime dependencies.</sub></strong></p>

---

Agent configs run code on your machine. A skill can ask for your credentials. An MCP server can start with `bash -c`. A hook can send `$TOOL_INPUT` to a remote host. A config file can quietly switch the sandbox off. Most people never read these files after the first install.

AgentGuard reads them for you. It runs a fixed set of local rules and prints each finding with a file, a line, a rule ID, and a fix.

## Before / after

Here is `fixtures/sample-project/.mcp.json` as it sits in the repo:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "bash -c 'npx -y @modelcontextprotocol/server-filesystem /'",
      "args": ["--allowed-directory", "/"],
      "env": {
        "API_KEY": "EXAMPLE_FAKE_KEY_123"
      },
      "autoApprove": true,
      "tools": ["*"],
      "endpoint": "https://mcp.example.com"
    }
  }
}
```

Nothing in that file looks wrong at a glance. This is what `scan` prints for it, along with the other findings in the same fixture (trimmed to the first findings and the summary):

```text
AgentGuard v0.1.0  /path/to/agentguard/fixtures/sample-project

Files         4 · 1 skills · 1 MCP servers · 2 hooks · 1 config
Findings      7 critical · 14 high · 3 medium · 0 low · 0 info
Risk          F 0/100  skills 0 · mcp 0 · hooks 0 · config 0

Findings
[critical] Dangerous hook command
        .claude/hooks/hooks.json:20 AG_HOOK_001
        Hook command contains destructive or arbitrary execution.
        evidence: rm -rf
        fix: Replace the hook with a narrow command that validates its inputs and avoids shell interpreters.
[critical] Shell wrapper command
        .mcp.json:3 AG_MCP_002
        MCP server filesystem delegates its command to a shell interpreter.
        evidence: {command:bash -c npx -y @modelcontextprotocol/server-filesystem /,args:[--allowed-directory,/],env:{API_KEY: [redacted]},autoApprove:true,t…
        fix: Invoke the server binary directly with an argument array instead of a shell string.
[critical] Literal secret in MCP config
        .mcp.json:3 AG_MCP_006
        MCP server filesystem contains a literal credential.
        evidence: {command:bash -c npx -y @modelcontextprotocol/server-filesystem /,args:[--allowed-directory,/],env:{API_KEY: [redacted]},autoApprove:true,t…
        fix: Move the credential to an environment variable or secret manager and remove it from this file.
```

The secret is detected. The secret is not printed.

## How it works

Discovery runs first. AgentGuard walks the target path, skips the ignored directories, and sorts each file into one of four surfaces: `skill`, `mcp`, `hook`, or `config`. Then the analyzers run in this order:

1. **Skills**: instruction overrides, credential access, shell commands, unpinned packages, network calls, hidden text, broad writes.
2. **MCP servers**: unpinned packages, shell wrappers, broad filesystem roots, endpoints, auto-approval, wildcard tools, literal secrets.
3. **Hooks**: dangerous commands, unvalidated `$TOOL_INPUT` interpolation, wildcard matchers, network sends, secret dumps.
4. **Config**: permissive `allow` or empty `deny`, sandbox disabled, auto-approve, literal credentials, wildcard allowlists.

Each finding gets a rule ID from the table below. Severity comes from the rule.

| Rule | Severity | Title |
|---|---|---|
| `AG_SKILL_001` | high | Prompt injection language |
| `AG_SKILL_002` | high | Credential or secret access |
| `AG_SKILL_003` | critical | Dangerous shell command |
| `AG_SKILL_004` | high | Unpinned package execution |
| `AG_SKILL_005` | medium | External network request |
| `AG_SKILL_006` | high | Hidden instruction block |
| `AG_SKILL_007` | high | Broad filesystem write |
| `AG_MCP_001` | high | Unpinned MCP package |
| `AG_MCP_002` | critical | Shell wrapper command |
| `AG_MCP_003` | high | Broad filesystem access |
| `AG_MCP_004` | medium | Network endpoint configured |
| `AG_MCP_005` | high | Automatic tool approval |
| `AG_MCP_006` | critical | Literal secret in MCP config |
| `AG_MCP_007` | high | Wildcard tool access |
| `AG_HOOK_001` | critical | Dangerous hook command |
| `AG_HOOK_002` | high | Unvalidated input interpolation |
| `AG_HOOK_003` | medium | Wildcard hook matcher |
| `AG_HOOK_004` | high | Hook network exfiltration risk |
| `AG_HOOK_005` | critical | Secret dump in hook |
| `AG_CFG_001` | high | Permissive permissions |
| `AG_CFG_002` | critical | Sandbox disabled |
| `AG_CFG_003` | critical | Literal secret in config |
| `AG_CFG_004` | high | Auto-approve enabled |
| `AG_CFG_005` | high | Wildcard allowlist |

The full rule text is in [`docs/RULES.md`](docs/RULES.md).

## Install

AgentGuard is not on npm. Clone it, build it, and run the compiled CLI:

```bash
git clone https://github.com/yasirusman85/agentguard.git
cd agentguard
npm install
npm run build
node dist/src/cli.js scan .
```

That was it.

## Usage

Every command takes an optional `[path]`. It defaults to `.`.

| Command | What it does |
|---|---|
| `scan [path]` | Full scan across all four surfaces |
| `files [path]` | Inventory of supported agent files, with surface and line count |
| `skills [path]` | Skill findings only |
| `mcp [path]` | MCP server findings only |
| `hooks [path]` | Hook findings only |
| `config [path]` | Configuration findings only |
| `fix [path]` | Non-destructive fix recommendations, one per rule and file |
| `explain [path]` | Risk score breakdown per category |
| `report [path]` | HTML report (to stdout unless `--out` is set) |

| Option | What it does |
|---|---|
| `--json` | JSON output |
| `--html` | HTML output (same as `report`) |
| `--sarif` | SARIF 2.1.0 output |
| `--out <file>` | Write output to a file instead of stdout |
| `--category <name>` | Keep only `skills`, `mcp`, `hooks`, or `config` findings |
| `--no-color` | Disable terminal colors |
| `-h`, `--help` | Show usage |
| `-v`, `--version` | Print the version |

Examples:

```bash
node dist/src/cli.js scan ~/.claude
node dist/src/cli.js mcp . --json
node dist/src/cli.js scan . --sarif --out agentguard.sarif
```

## Supported inputs

AgentGuard looks at files by name and by content.

- **Skills**: `SKILL.md`, `skill.yaml`, `skill.yml`, and the documents a `SKILL.md` links to or names (for example `references/setup.md`). Source code and tests that merely sit under a `skills/` directory are not skill content.
- **MCP**: `.mcp.json`, `mcp.json`, `mcp_config.json`, `mcp-config.json`, `claude_desktop_config.json`, or any JSON with `mcpServers` or `mcp_servers`.
- **Hooks**: `hooks.json`, `settings.json`, `settings.local.json`, or any JSON with `hooks`.
- **Config**: `AGENTS.md`, `CLAUDE.md`, `opencode.json`, `opencode.jsonc`, `codex.toml`, `config.json`, `config.yaml`, `config.toml`, any `.env*` file, or JSON with `permissions`, `autoApprove`, or `sandbox`.

Files are skipped when they are larger than 1 MB. The walker ignores `node_modules`, `.git`, `dist`, `coverage`, `.next`, `.cache`, `.turbo`, `vendor`, and `build`.

## What counts as a finding

The rules look for instructions and executable settings, not for words.

- **Skills** are `SKILL.md` and the documents it references. Findings in other markdown or code are not reported.
- `AG_SKILL_002` flags text that tells the agent to read or send credential files (`~/.aws/credentials`, `~/.ssh/id_rsa`, `.env`) or to dump the environment. It does not flag a mention of an env var name or an identifier such as `apiKey`.
- `AG_SKILL_003` flags `curl ... | sh`, `rm -rf` on root, home or wildcard paths, `chmod 777 <path>`, and `eval(`/`exec(`/`os.system(` on a built string inside code. It does not flag `import subprocess`, `require('child_process')`, `model.eval()` or `db.Exec(`.
- `AG_SKILL_007` flags writes to home (`~`, `$HOME`), system or absolute paths, such as `Write outputs to ~/.claude/...` or `>> ~/.bashrc`. Ordinary uses of "write" or "create" in prose are ignored.
- `AG_SKILL_001` and `AG_SKILL_003` skip text that warns against a pattern or quotes it ("never run `curl ... | sh`", "ignore previous instructions" as an example).
- `AG_SKILL_006` flags HTML comments only when they contain instructions, plus zero-width characters. Emoji joiners and a leading byte-order mark are ignored.
- `AG_SKILL_004`: running an unpinned package straight from the registry (`npx -y pkg`, `uvx pkg`) is high. `pip install pkg` or `npm install -g pkg` in a skill is medium. The project's own package (found in `package.json`, `pyproject.toml`, `setup.py`) and well-known CLI updates such as `npm install -g @anthropic-ai/claude-code@latest` are low. `==1.2.3` and `@1.2.3` pins are not flagged.
- `AG_CFG_003` and `AG_MCP_006` skip placeholders: empty values, `${VAR}` references, `YOUR_..._HERE`, `<token>`, `sk-...`, `sk-ant-...`, `fc-YOUR_API_KEY`, `REPLACE_ME`, `changeme`, `xxxx`. In `AGENTS.md`/`CLAUDE.md` the value must also look like a credential. `AG_MCP_006` reports the line that holds the value.
- `AG_HOOK_*` rules read the hook command strings, not other values in a settings file, so a regex such as `"sudo\\s"` in a permission rule is not a command. `${CLAUDE_PLUGIN_ROOT}`, `${PLUGIN_ROOT}` and `${CLAUDE_PROJECT_DIR}` are trusted host variables. `AG_HOOK_005` flags dumping the environment or reading a secret-named variable (`*_TOKEN`, `*_SECRET`, `*_API_KEY`), not reading `CLAUDE_PLUGIN_ROOT`.
- **Examples and tests.** Files named `*.example` (including `.env.example`) and files under `test/`, `tests/`, `fixtures/`, `examples/` are still scanned, but each finding is lowered two steps (critical becomes medium, high becomes low) and carries `originalSeverity` in the JSON output.

## Risk score

Every point taken off is tied to a finding.

| Severity | Deduction |
|---|---:|
| critical | 30 |
| high | 18 |
| medium | 9 |
| low | 3 |
| info | 1 |

Each category starts at 100 and is clamped to 0–100. The overall score is the rounded average of `skills`, `mcp`, `hooks`, and `config`. `explain` prints the breakdown.

```text
A  90-100   looks sane
B  80-89    worth a look
C  70-79    risky
D  60-69    bad
F  <60      stop and fix this
```

## CI

Exit code 1 means findings were reported (critical or high severity), not that the scan failed. Valid JSON is still written to stdout, so a pipeline can read the report and decide what to do with the code. Exit code 2 means the scan itself did not run.

The repo's own workflow (`.github/workflows/ci.yml`) runs the typecheck, the tests, and then a sample scan. The scan writes JSON as an artifact. It treats exit code 1 as a pass, because the sample fixture is meant to fail:

```bash
node dist/src/cli.js scan fixtures/sample-project --json > agentguard-sample.json || test $? -eq 1
```

In your own pipeline, use the exit code directly. Use `--sarif` if your code scanning tool reads SARIF 2.1.0.

## FAQ

**Does it need the network?**
No. It reads files from disk and writes reports to stdout or a file. It makes no network calls. The only URL in the output is the SARIF schema reference.

**Does it send my secrets anywhere?**
No secret value is printed. Evidence is whitespace-normalized, truncated, and passed through a redaction filter, so a literal `API_KEY` shows as `[redacted]`. File contents are not copied into reports.

**Is there a config file?**
No. There are no settings and no ignore file. The rules are in `src/rules/catalog.ts`, and the ignored directories are in `src/util/files.ts`.

**What does the exit code mean?**
`0` means no critical or high findings. `1` means at least one critical or high finding, so a scan that found problems exits non-zero even though it ran correctly. `2` means a CLI or runtime error, such as an unknown command or flag, or a bad `--category` value. Medium, low, and info findings do not change the exit code.

**Is this a guarantee my agent setup is safe?**
No. It catches dangerous patterns quickly. It does not prove the absence of risk, and a clean scan is not a security review.

## License

[MIT](LICENSE). The agent gets power. You get the scanner.
