// The brain dropdown's data path (owner order, 2026-12-19): the brain setting picks from the Kingmaker
// Brain Library (lib/brain-library.mjs, library.json), not the static catalog in lib/models.mjs, and the
// list is ordered for THIS Mac — the library's own picks for this Mac's profile class first (with any
// measured rotation proposal from proposePicks), then the remaining library models eligible for the
// class. No ranking is invented here: suggested order and the available order both sort by the library's
// own roleScore() on this class's bench files; a model with no bench on this class scores null and sorts
// after every measured one (the library's stance: nothing is proposed against an unmeasured result).
//
// Selection writes through the SAME path the brain setting has always used: lib/models.mjs
// saveModelChoice()/readModelChoice() (state/local-model.txt), which cmdStart pins into BRAIN_ROLES at
// launch via chosenModelEnv(). The choice is a single state file — it is not per-tenant today, and this
// module does not invent a per-tenant split.
//
// This module is the view-model the settings UI consumes: brainChoices()/loadBrainChoices() return plain
// JSON ({ schema, device, chosen, libraryError, entries[] }). The Swift settings surface is not in this
// tree; wiring the dropdown control to this shape is seat work (see BRAIN-DROPDOWN-RECEIPT.md).

import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { eligible, libraryFetchFile, proposePicks, roleScore } from './brain-library.mjs';
import { classFor, detectMac, profileFor, PROFILES, readProfileOverride, ROLES } from './mac-profiles.mjs';
import { findModel, MODEL_CATALOG, readModelChoice, saveModelChoice } from './models.mjs';

export const BRAIN_CHOICES_SCHEMA = 'kingmaker.brain-choices/1';

const round1 = (n) => Math.round(n * 10) / 10;

/** Pure: a library model's known footprint in GB — the largest measured resident figure across its
 *  benches, else its published weights size. null when the library says nothing about its size. */
export function modelSizeGb(m) {
  const held = (m?.bench ?? []).map((b) => b?.holdsGb).filter((n) => typeof n === 'number');
  if (held.length) return round1(Math.max(...held));
  if (typeof m?.weights?.size === 'number') return round1(m.weights.size / 1e9);
  return null;
}

/** Pure: the model's best roleScore for `role` on this class's own bench files; null when it has no
 *  usable bench on this class (unmeasured here) or every run scores -1 (cannot hold the role). */
export function scoreOnClass(m, role, classRow) {
  const files = classRow?.measuredOn ?? [];
  if (!files.length) return null;
  let best = null;
  for (const b of m?.bench ?? []) {
    if (!files.includes(b?.file)) continue;
    const s = roleScore(role, b);
    if (s >= 0 && (best === null || s > best)) best = s;
  }
  return best;
}

/** Pure: was this model measured on this class's own bench files? */
export const measuredOnClass = (m, classRow) => (m?.bench ?? []).some((b) => (classRow?.measuredOn ?? []).includes(b?.file));

const byScoreThenTag = (a, b) => {
  if (a.score !== b.score) {
    if (a.score === null) return 1;
    if (b.score === null) return -1;
    return b.score - a.score;
  }
  return a.tag.localeCompare(b.tag);
};

/**
 * Pure: the ordered dropdown entries for one profile class from a parsed library.json.
 *   installedTags — tags Ollama already has (the puller lands library weights in Ollama under the tag).
 *   pulledSlugs   — slugs whose assembled GGUF is on disk under state/models/library/<slug>/.
 *   chosen        — the tag the brain setting currently holds (readModelChoice()).
 * Suggested first: the class's pick for each role (classes[].roles), plus any model proposePicks()
 * proposes as a measured change for this class (marked proposedChange). Then the remaining models that
 * are eligible() for the class in at least one role AND whose known footprint fits the class budget
 * (classes[].maxResidentGb) — an oversize model is never offered to a class it cannot fit. Retired and
 * local/ models never appear (eligible() already refuses local/). bigOptions appear last, only on Macs
 * at or above the smallest RAM they are listed for.
 */
export function brainChoices(lib, { cls, installedTags = new Set(), pulledSlugs = new Set(), chosen = '' } = {}) {
  const classRow = (lib?.classes ?? []).find((c) => c.class === cls)
    ?? { class: cls, roles: PROFILES[cls] ? Object.fromEntries(ROLES.map((r) => [r, PROFILES[cls][r]])) : {}, maxResidentGb: PROFILES[cls]?.maxResidentGb ?? 0, status: 'estimate', measuredOn: [] };
  const budget = classRow.maxResidentGb ?? PROFILES[cls]?.maxResidentGb ?? 0;

  const proposals = new Map(); // `${role}` -> proposed tag, this class only, change rows only
  try {
    for (const row of proposePicks(lib)) if (row.class === cls && row.change) proposals.set(row.role, row.best);
  } catch { /* a library without the bench shape proposePicks needs: picks alone still stand */ }

  const pickRoles = new Map(); // tag -> [roles it is picked or proposed for, on this class]
  const addPick = (tag, role) => { if (tag && tag !== 'PENDING') pickRoles.set(tag, [...(pickRoles.get(tag) ?? []), role]); };
  for (const [role, tag] of Object.entries(classRow.roles ?? {})) addPick(tag, role);
  for (const [role, tag] of proposals) addPick(tag, role);

  const entry = (m, suggested) => {
    const roles = ROLES.filter((r) => eligible(m, r, classRow));
    const scores = roles.map((r) => scoreOnClass(m, r, classRow)).filter((s) => s !== null);
    return {
      id: m.slug, tag: m.tag, slug: m.slug,
      name: String(m.tag).replace(/^hf\.co\//, ''),
      roles, pickRoles: pickRoles.get(m.tag) ?? [],
      suggested, proposedChange: (pickRoles.get(m.tag) ?? []).some((r) => proposals.get(r) === m.tag),
      score: scores.length ? Math.round(Math.max(...scores)) : null,
      basis: measuredOnClass(m, classRow) ? 'measured' : 'estimate',
      sizeGb: modelSizeGb(m),
      license: m.license ?? null, redistributable: Boolean(m.redistributable),
      weightsInLibrary: Boolean(m.weights),
      installed: installedTags.has(m.tag) || pulledSlugs.has(m.slug),
      chosen: m.tag === chosen,
    };
  };

  const suggested = [], available = [];
  for (const m of lib?.models ?? []) {
    if (!m?.tag || m.status === 'retired') continue;
    if (pickRoles.has(m.tag)) { suggested.push(entry(m, true)); continue; }
    const e = entry(m, false);
    if (!e.roles.length) continue;
    if (e.sizeGb !== null && e.sizeGb > budget) continue; // cannot fit this class: never offered
    available.push(e);
  }
  suggested.sort(byScoreThenTag);
  available.sort(byScoreThenTag);

  const entries = [...suggested, ...available];
  return { classRow, entries };
}

/** Pure: the degraded list when the library cannot be read — the locally installed brains only, built
 *  from the static catalog where a tag matches it. The failure itself rides on the result (loadBrainChoices),
 *  never a silent empty list. */
export function localOnlyChoices({ installedTags = new Set(), chosen = '' } = {}) {
  const entries = [...installedTags].sort().map((tag) => {
    const cat = findModel(tag);
    return {
      id: cat?.id ?? tag, tag, slug: cat?.id ?? tag, name: tag.replace(/^hf\.co\//, ''),
      roles: [], pickRoles: [], suggested: false, proposedChange: false, score: null,
      basis: 'estimate', sizeGb: cat?.gb ?? null, license: null, redistributable: false,
      weightsInLibrary: false, installed: true, chosen: tag === chosen,
    };
  });
  return entries;
}

/** The default library read: library.json through the Brain Library access layer (lib/brain-library.mjs). */
export async function fetchLibraryJson(opts = {}) {
  const res = await libraryFetchFile('library.json', opts);
  return res.json();
}

/** Slugs whose pulled GGUF is assembled on disk (the puller's landing: state/models/library/<slug>/<gguf>). */
export function pulledLibrarySlugs(state, lib) {
  const out = new Set();
  for (const m of lib?.models ?? []) {
    if (m?.weights?.gguf && existsSync(join(state, 'models', 'library', m.slug, m.weights.gguf))) out.add(m.slug);
  }
  return out;
}

/**
 * The dropdown view-model for THIS Mac. Hardware comes from the existing detection path
 * (detectMac + profileFor honouring the owner's saved profile override), the class from classFor via
 * profileFor. On any library failure the result degrades to the locally installed brains with
 * `libraryError` set — the UI shows the failure and the local list, never an empty dropdown.
 * `fetchLibrary`, `mac`, and `installedTags` are injectable for fixtures.
 */
export async function loadBrainChoices({ paths, mac = null, fetchLibrary = fetchLibraryJson, installedTags = new Set(), fetchOpts = {} } = {}) {
  const detected = mac ?? detectMac();
  const profile = profileFor(detected, { override: paths?.state ? readProfileOverride(paths.state) : 'auto' });
  const cls = profile.class;
  const chosen = paths?.state ? readModelChoice(paths) : '';
  const device = {
    chip: detected?.chip ?? null, brand: detected?.brand ?? null, ramGb: detected?.ramGb ?? null,
    class: cls, classLabel: profile.label, profileOverridden: profile.overridden,
  };
  let lib;
  try {
    lib = await fetchLibrary(fetchOpts);
    if (!lib || !Array.isArray(lib.models) || !Array.isArray(lib.classes)) throw new Error('the brain library answered with an unreadable library.json');
  } catch (e) {
    return {
      schema: BRAIN_CHOICES_SCHEMA, device,
      classStatus: null, chosen,
      libraryError: String(e?.message ?? e),
      entries: localOnlyChoices({ installedTags, chosen }),
    };
  }
  const pulled = paths?.state ? pulledLibrarySlugs(paths.state, lib) : new Set();
  const { classRow, entries } = brainChoices(lib, { cls, installedTags, pulledSlugs: pulled, chosen });
  // bigOptions: for Macs beyond every profile class — last, estimate-only, only when this Mac's RAM
  // reaches the smallest size they are listed for.
  const ramGb = detected?.ramGb ?? 0;
  for (const o of lib.bigOptions ?? []) {
    const minRam = Math.min(...(o.forRamGb ?? [Infinity]));
    if (!(ramGb >= minRam) || entries.some((e) => e.tag === o.tag)) continue;
    entries.push({
      id: o.slug ?? o.tag, tag: o.tag, slug: o.slug ?? o.tag, name: String(o.tag).replace(/^hf\.co\//, ''),
      roles: [], pickRoles: [], suggested: false, proposedChange: false, score: null,
      basis: 'estimate', sizeGb: (o.files ?? []).length ? round1(Math.min(...o.files.map((f) => f.gb))) : null,
      license: o.license ?? null, redistributable: false, weightsInLibrary: false,
      installed: installedTags.has(o.tag), chosen: o.tag === chosen,
    });
  }
  return { schema: BRAIN_CHOICES_SCHEMA, device, classStatus: classRow.status ?? 'estimate', chosen, libraryError: null, entries };
}

/** Select a brain through the existing brain-setting path — the same write `kingmaker models use`
 *  makes (state/local-model.txt via lib/models.mjs). Returns the tag now held. */
export function selectBrain(paths, tag) {
  saveModelChoice(paths, tag);
  return readModelChoice(paths);
}
