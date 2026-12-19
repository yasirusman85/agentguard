import type { ScanResult } from '../types.js';

export function renderJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export function renderResultJson(result: ScanResult): string {
  return renderJson(result);
}
