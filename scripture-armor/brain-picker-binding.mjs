// scripture-armor/brain-picker-binding.mjs — the dashboard's binding to the
// Kingmaker Brain Library picker (lib/brain-picker.mjs: loadBrainChoices /
// selectBrain — the same view-model `kingmaker models brains` prints, and the
// same saveModelChoice() write `kingmaker models use` makes).
//
// BINDING RULE (the streaming binding's rule, 2026-11-05): this module binds
// ONLY to a picker chain that ships inside this product's own tree (in a
// source checkout: ../lib/brain-picker.mjs; in a staged bundle:
// ./brain-picker/brain-picker.mjs, staged flat by build-standalone.mjs from
// the same lib/ sources, byte-identical). It never reaches into another
// build's tree at runtime. When no chain is present at either location the
// binding fails closed and names the wall; the dashboard route surfaces that
// wall to the page instead of serving an empty dropdown.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const BRAIN_PICKER_SCHEMA = 'scripture-armor.brain-picker/1';
export const WALL_NO_PICKER = 'WALL-BRAIN-PICKER-ABSENT: no Brain Library picker (lib/brain-picker.mjs: loadBrainChoices/selectBrain) is present in this installation; the binding binds only to a picker chain inside this product\'s own tree (bundle: brain-picker/brain-picker.mjs; checkout: ../lib/brain-picker.mjs) and never improvises a substitute.';

const HERE = path.dirname(fileURLToPath(import.meta.url));

export function brainPickerCandidates({ bundleRoot = HERE } = {}) {
  return [
    path.join(bundleRoot, 'brain-picker', 'brain-picker.mjs'),
    path.join(bundleRoot, '..', 'lib', 'brain-picker.mjs'),
  ];
}

/** Resolve the binding. Inert: performs no network or file writes. */
export function resolveBrainPickerBinding(opts = {}) {
  const candidates = brainPickerCandidates(opts);
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    return { schema: BRAIN_PICKER_SCHEMA, available: false, wall: WALL_NO_PICKER, candidates };
  }
  return { schema: BRAIN_PICKER_SCHEMA, available: true, pickerPath: found, candidates };
}

/**
 * The installed set the picker marks: Ollama's own tag list, the same probe
 * the CLI makes (lib/cli.mjs ollamaModels). Loopback only — this never
 * leaves the machine. Unreachable Ollama = empty set: brains still list,
 * none marked installed, and the dashboard refuses a pin of an uninstalled
 * brain with the pull command named rather than writing a choice that
 * points at weights which do not exist here. The probe lives in this
 * binding, not in dashboard.mjs: the dashboard server module makes no
 * direct fetch calls (its egress goes through its injected seams), a
 * boundary the dashboard-boundary test enforces on its source.
 */
export async function ollamaInstalledTags(fetchImpl = globalThis.fetch) {
  try {
    const r = await fetchImpl('http://127.0.0.1:11434/api/tags', { signal: AbortSignal.timeout(10000) });
    return new Set(r.ok ? ((await r.json())?.models ?? []).map((m) => m.name).filter(Boolean) : []);
  } catch { return new Set(); }
}

/**
 * Load the picker and the paths module that sits beside it — the same
 * directory in both layouts, so the dashboard resolves the engine's paths
 * with the chain's own resolvePaths(), never with a copied rule. Throws an
 * error carrying the wall when the chain is absent or incomplete.
 */
export async function loadBrainPicker(opts = {}) {
  const binding = resolveBrainPickerBinding(opts);
  if (!binding.available) throw Object.assign(new Error(binding.wall), { code: 'BRAIN_PICKER_ABSENT' });
  const dir = path.dirname(binding.pickerPath);
  const picker = await import(pathToFileURL(binding.pickerPath).href);
  const pathsModule = await import(pathToFileURL(path.join(dir, 'paths.mjs')).href);
  if (typeof picker.loadBrainChoices !== 'function' || typeof picker.selectBrain !== 'function' || typeof pathsModule.resolvePaths !== 'function') {
    throw Object.assign(new Error('WALL-BRAIN-PICKER-ABSENT: the resolved brain picker chain lacks the loadBrainChoices/selectBrain/resolvePaths exports'), { code: 'BRAIN_PICKER_ABSENT' });
  }
  return { binding, picker, pathsModule };
}

// Reuse the library picker implementation, not the other product's state.
export async function loadArmorBrainPicker(identityDir) {
  if (typeof identityDir !== 'string' || !path.isAbsolute(identityDir)) {
    throw new TypeError('Armor brain picker requires an absolute identity directory');
  }
  const { picker, pathsModule } = await loadBrainPicker();
  return {
    paths: { ...pathsModule.resolvePaths(), state: path.join(identityDir, 'brain-library') },
    loadBrainChoices: picker.loadBrainChoices,
    selectBrain: picker.selectBrain,
  };
}
