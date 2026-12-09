#!/usr/bin/env node
// Terminal view of the persisted device-firewall status: node firewall/status-cli.mjs <profileDir>
// Read-only: never runs setup, never touches the network or the OS firewall.
import path from 'node:path';
import { readStatusView, renderStatusText } from './status-view.mjs';
const dir = process.argv[2];
if (!dir) { console.error('usage: status-cli.mjs <absolute firewall profile dir>'); process.exit(2); }
console.log(renderStatusText(readStatusView(path.resolve(dir))));
