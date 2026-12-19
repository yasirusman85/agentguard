# Contributing

Thanks for helping improve AgentGuard.

## Development

```bash
npm install
npm run typecheck
npm test
```

Run the CLI against the sample project:

```bash
node dist/src/cli.js scan fixtures/sample-project
```

## Adding a rule

1. Add rule metadata to `src/rules/catalog.ts`.
2. Implement detection in the appropriate analyzer under `src/analyzers/`.
3. Use `makeFinding` or `patternFinding` so evidence is redacted consistently.
4. Add a fixture case and a test in `test/scan.test.ts`.
5. Update `docs/RULES.md`.

## Principles

- Deterministic local checks only.
- No network calls and no API keys.
- Never copy raw file contents into findings or reports.
- Fix recommendations must be non-destructive.
- Prefer precise rules with clear evidence over broad heuristics.

## Pull requests

Keep changes focused, include tests, and make sure typecheck and tests pass before opening a pull request.
