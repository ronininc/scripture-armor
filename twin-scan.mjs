#!/usr/bin/env node
// twin-scan.mjs — CLI for the sequential digital-twin posture scan.
// Programmatic API: import { scanTwin, loadTwin, STAGE_ORDER } from './lib/twin-scan.mjs'
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { cliMain } from './lib/twin-scan.mjs';

export { STAGE_ORDER, TWIN_SCHEMA, REPORT_SCHEMA, USAGE, loadTwin, scanTwin, cliMain } from './lib/twin-scan.mjs';

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  process.exit(cliMain(process.argv.slice(2)));
}
