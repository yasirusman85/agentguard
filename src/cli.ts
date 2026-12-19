import { recommendationsFrom, renderRecommendationsTerminal } from './fixes/recommendations.js';
import { scan } from './engine.js';
import { renderHtml } from './reports/html.js';
import { writeOutput } from './reports/index.js';
import { renderJson, renderResultJson } from './reports/json.js';
import { renderSarif } from './reports/sarif.js';
import {
  renderFilesTerminal,
  renderFindingsTerminal,
  renderScoreTerminal,
  renderTerminal
} from './reports/terminal.js';
import type { Category, CommandOptions, Finding, ScanResult, Surface } from './types.js';
import { VERSION } from './version.js';

type Command = 'scan' | 'files' | 'skills' | 'mcp' | 'hooks' | 'config' | 'fix' | 'report' | 'explain';

interface CliInput {
  command: Command;
  target: string;
  options: CommandOptions;
  help: boolean;
  version: boolean;
  errors: string[];
}

const COMMANDS: Command[] = ['scan', 'files', 'skills', 'mcp', 'hooks', 'config', 'fix', 'report', 'explain'];
const CATEGORIES = new Set(['skills', 'mcp', 'hooks', 'config']);

const USAGE = `AgentGuard v${VERSION}

Usage:
  agentguard scan [path]              Full security scan
  agentguard files [path]             Supported agent file inventory
  agentguard skills [path]            Skill findings
  agentguard mcp [path]               MCP server findings
  agentguard hooks [path]             Hook findings
  agentguard config [path]            Configuration findings
  agentguard fix [path]               Non-destructive fix recommendations
  agentguard report [path]            HTML report
  agentguard explain [path]           Risk score explanation

Options:
  --json              JSON output
  --html              HTML report
  --sarif             SARIF 2.1.0 output
  --out <file>        Write output to file
  --category <name>   Filter to skills, mcp, hooks, or config
  --no-color          Disable terminal colors
  --help              Show help
  --version           Show version
`;

function defaultOptions(): CommandOptions {
  return {
    json: false,
    html: false,
    sarif: false,
    out: undefined,
    category: undefined,
    noColor: false
  };
}

function parseArgs(argv: string[]): CliInput {
  const options = defaultOptions();
  const errors: string[] = [];
  let command: Command | undefined;
  let target: string | undefined;
  let help = false;
  let version = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg) {
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg === '--version' || arg === '-v') {
      version = true;
      continue;
    }
    if (arg === '--json') {
      options.json = true;
      continue;
    }
    if (arg === '--html') {
      options.html = true;
      continue;
    }
    if (arg === '--sarif') {
      options.sarif = true;
      continue;
    }
    if (arg === '--no-color') {
      options.noColor = true;
      continue;
    }
    if (arg === '--out' || arg === '--category') {
      const value = argv[index + 1];
      if (!value || value.startsWith('--')) {
        errors.push(`${arg} requires a value`);
        index += 1;
        continue;
      }
      if (arg === '--out') {
        options.out = value;
      } else {
        if (!CATEGORIES.has(value)) {
          errors.push(`Invalid category: ${value}`);
        }
        options.category = value;
      }
      index += 1;
      continue;
    }
    if (arg.startsWith('--')) {
      errors.push(`Unknown option: ${arg}`);
      continue;
    }
    if (!command) {
      if (COMMANDS.includes(arg as Command)) {
        command = arg as Command;
      } else {
        errors.push(`Unknown command: ${arg}`);
      }
      continue;
    }
    if (!target) {
      target = arg;
      continue;
    }
    errors.push(`Unexpected argument: ${arg}`);
  }

  return {
    command: command ?? 'scan',
    target: target ?? '.',
    options,
    help,
    version,
    errors
  };
}

function categoryFor(command: Command, requested: string | undefined): Category | undefined {
  if (requested && CATEGORIES.has(requested)) {
    return requested as Category;
  }
  if (command === 'skills' || command === 'mcp' || command === 'hooks' || command === 'config') {
    return command;
  }
  return undefined;
}

function surfaceFor(category: Category | undefined): Surface | undefined {
  if (!category) {
    return undefined;
  }
  if (category === 'skills') {
    return 'skill';
  }
  if (category === 'hooks') {
    return 'hook';
  }
  return category;
}

function findingsFor(result: ScanResult, command: Command): Finding[] {
  if (command === 'skills') {
    return result.findings.filter((item) => item.category === 'skills');
  }
  if (command === 'mcp') {
    return result.findings.filter((item) => item.category === 'mcp');
  }
  if (command === 'hooks') {
    return result.findings.filter((item) => item.category === 'hooks');
  }
  if (command === 'config') {
    return result.findings.filter((item) => item.category === 'config');
  }
  return result.findings;
}

function renderValue(input: CliInput, result: ScanResult): string {
  const { command, options } = input;
  const findings = findingsFor(result, command);
  const noColor = options.noColor || Boolean(options.out);

  if (options.json) {
    if (command === 'files') {
      return renderJson(result.files);
    }
    if (command === 'explain') {
      return renderJson(result.score);
    }
    if (command === 'fix') {
      return renderJson(recommendationsFrom(result));
    }
    if (command !== 'scan') {
      return renderJson({
        version: result.version,
        root: result.root,
        generatedAt: result.generatedAt,
        findings,
        score: result.score
      });
    }
    return renderResultJson(result);
  }

  if (options.sarif) {
    return renderSarif({ ...result, findings });
  }

  if (options.html || command === 'report') {
    return renderHtml({ ...result, findings });
  }

  if (command === 'files') {
    return renderFilesTerminal(result, noColor);
  }
  if (command === 'explain') {
    return renderScoreTerminal(result, noColor);
  }
  if (command === 'fix') {
    return renderRecommendationsTerminal(recommendationsFrom(result));
  }
  if (command !== 'scan') {
    return renderFindingsTerminal(result, findings, command, noColor);
  }
  return renderTerminal(result, noColor);
}

function main(): void {
  const input = parseArgs(process.argv.slice(2));

  if (input.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (input.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (input.errors.length > 0) {
    process.stderr.write(`${input.errors.join('\n')}\n\n${USAGE}`);
    process.exitCode = 2;
    return;
  }

  const category = categoryFor(input.command, input.options.category);
  const result = scan(input.target, { category, surface: surfaceFor(category) });
  writeOutput(renderValue(input, result), input.options.out);

  if (result.counts.critical > 0 || result.counts.high > 0) {
    process.exitCode = 1;
  }
}

try {
  main();
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`agentguard: ${message}\n`);
  process.exitCode = 2;
}
