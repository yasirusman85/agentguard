# Changelog

## Unreleased

- Fewer false positives on real repositories. Rules now read instructions, not words: prose verbs no longer trigger `AG_SKILL_007`, env var names and identifiers no longer trigger `AG_SKILL_002`, imports and method names no longer trigger `AG_SKILL_003`.
- Only `SKILL.md` and the documents it references are skill content; source files under a `skills/` path are not.
- Placeholders (`YOUR_KEY_HERE`, `sk-...`, `${VAR}`, empty) are not literal secrets. `AG_MCP_006` reports the line of the value.
- Pinned MCP packages (`pkg==1.2.3`, `pkg@1.2.3`) are not flagged by `AG_MCP_001`.
- Hook rules read command strings only and trust `${CLAUDE_PLUGIN_ROOT}`, `${PLUGIN_ROOT}`, `${CLAUDE_PROJECT_DIR}`.
- Findings in example, test and fixture files are lowered two severity steps and carry `originalSeverity`.
- Line numbers now point at the line that holds the evidence.
- README documents that exit code 1 means findings were reported.

## 0.1.0

- Initial release.
- Local-first scanning of agent skills, MCP servers, hooks, and configuration files.
- Deterministic rules for prompt injection, credential access, dangerous commands, unpinned packages, wildcard permissions, and hard-coded secrets.
- Terminal, JSON, HTML, and SARIF reports.
- Non-destructive fix recommendations and category risk scoring.
- Sample project fixtures and CI workflow.
