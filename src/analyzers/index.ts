import type { Finding, ScanContext, TargetFile } from '../types.js';
import { analyzeConfig } from './config.js';
import { analyzeHooks } from './hooks.js';
import { analyzeMcp } from './mcp.js';
import { analyzeSkills } from './skills.js';

export interface Analyzer {
  name: string;
  analyze(targets: TargetFile[], context: ScanContext): Finding[];
}

export const analyzers: Analyzer[] = [
  { name: 'skills', analyze: analyzeSkills },
  { name: 'mcp', analyze: analyzeMcp },
  { name: 'hooks', analyze: analyzeHooks },
  { name: 'config', analyze: analyzeConfig }
];
