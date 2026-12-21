// Build/audit tool only. The legacy registry is data, never dispatch input.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const source = new URL('../tool-registry.json', import.meta.url);
export function catalogDisposition(registry) {
  if (registry?.schema !== 'scripture-armor.tool-display-registry/1' || !Array.isArray(registry.tools)) {
    throw new Error('Unrecognized Armor catalog');
  }
  const ids = new Set();
  const entries = registry.tools.map(({id}) => {
    if (typeof id !== 'string' || !/^[a-z][a-z0-9-]{0,95}$/.test(id) || ids.has(id)) {
      throw new Error('Invalid or duplicate Armor catalog identity');
    }
    ids.add(id);
    return Object.freeze({
      id, legacyExecution: 'not-admitted',
      review: id === 'source-scan' ? 'limited-source-candidate' : 'no-verified-offline-replacement',
    });
  });
  if (!ids.has('source-scan')) throw new Error('Missing source-scan identity');
  return Object.freeze(entries);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 2) throw new Error('Unexpected arguments');
  const entries = catalogDisposition(JSON.parse(readFileSync(source, 'utf8')));
  process.stdout.write(JSON.stringify({
    schema: 'scripture-armor.local-drop-catalog-disposition/1',
    inventoryEntries: entries.length, legacyEntryPointsAdmitted: 0, entries,
  }, null, 2) + '\n');
}
