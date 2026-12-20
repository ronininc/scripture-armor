#!/usr/bin/env node
// run-tests-brain-dropdown.mjs — fixture suite (FIXTURE-GRADE) for the brain dropdown data path
// (lib/brain-picker.mjs, owner order 2026-12-19): the brain setting feeds from the Kingmaker Brain
// Library and suggests the top fits for this Mac's hardware class.
//   (a) a high-RAM class device gets its OWN class's picks on top, not another class's
//   (b) a low-RAM device is NOT offered a model whose size exceeds its class budget
//   (c) measured picks outrank estimates where the library data says so (roleScore on-class only)
//   (d) selecting an entry persists through the existing brain-setting path (models.mjs choice file)
//   (e) library fetch failure degrades to the locally installed brains, failure visible
// Plus: a proposePicks measured rotation lands in the suggested group, installed/chosen marks, and an
// integration pass over the real buildLibrary() output shape.
// Run: node test/run-tests-brain-dropdown.mjs   (from the armor tree root)

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { brainChoices, loadBrainChoices, selectBrain, modelSizeGb } = await import(path.join(ROOT, 'lib/brain-picker.mjs'));
const { readModelChoice } = await import(path.join(ROOT, 'lib/models.mjs'));
const { buildLibrary } = await import(path.join(ROOT, 'lib/brain-library.mjs'));
const { PROFILES } = await import(path.join(ROOT, 'lib/mac-profiles.mjs'));

let pass = 0, fail = 0;
function check(name, cond, detail = '') {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? ' — ' + detail : '')); }
}
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'brain-dropdown-'));
const paths = { state: tmp };

/* ---------- fixture library.json (the published shape) ---------- */
const bench = (file, tokS, holdsGb, tools, route, write) => ({ file, context: 8192, tokS, loadS: 1, holdsGb, tools, nativeTools: true, route, write, fits: true, why: null, error: null, host: 'Apple M5 Pro', ramGb: 24, simulatedAsGb: null });
const model = (tag, slug, over = {}) => ({ tag, slug, from: tag.replace(/^hf\.co\//, ''), base: null, license: 'apache-2.0', kind: 'stock', redistributable: true, note: null, capabilities: [], picks: [], status: 'option', bench: [], weights: null, ...over });

const SMALL_A = 'hf.co/acme/Small-A-3B-GGUF:i1-Q4_K_M';       // class 8 pick (router/writer/reasoning)
const SMALL_B = 'hf.co/acme/Small-B-3B-GGUF:Q4_K_M';          // class 16 pick; also benched on class 8
const CODER_S = 'acme/qwen-coder:1.5b';                       // class 8 coder pick
const ROUTER_BIG = 'hf.co/acme/Router-Big-1.7B-GGUF:Q4_K_M'; // class 32 router pick
const OLD_WRITER = 'hf.co/acme/Old-Writer-14B-GGUF:Q4_K_M';   // class 32 writer pick (score 80)
const MID_D = 'hf.co/acme/Mid-D-8B-GGUF:Q4_K_M';              // measured challenger on 32 (score 95, 2 runs)
const CODER_BIG = 'hf.co/acme/Big-Coder-30B-GGUF:i1-IQ3_M';   // class 32 coder pick
const BIG_C = 'hf.co/acme/Big-C-27B-GGUF:i1-IQ4_XS';          // class 32 reasoning pick, 17 GB — too big for 8
const EST_E = 'hf.co/acme/Est-E-9B-GGUF:Q4_K_M';              // never measured anywhere, 6 GB
const W = (size, gguf) => ({ release: 'rel', gguf, sha256: 'a'.repeat(64), size, modelfile: 'Modelfile', parts: [] });

const LIB = {
  schema: 'kingmaker.brain-library/1', repo: 'ronininc/kingmaker-brain-library', updatedAt: '2026-12-19T00:00:00Z',
  classes: [
    { class: 8, pack: '8', label: '8 GB standard', roles: { router: SMALL_A, writer: SMALL_A, coder: CODER_S, vision: 'PENDING', reasoning: SMALL_A }, maxResidentGb: 3.3, context: 4096, concurrent: 1, status: 'measured', measuredOn: ['bench-8.json'] },
    { class: 16, pack: '16', label: '16 GB', roles: { router: SMALL_B, writer: SMALL_B, coder: CODER_S, vision: 'PENDING', reasoning: SMALL_B }, maxResidentGb: 7.5, context: 8192, concurrent: 2, status: 'estimate', measuredOn: [] },
    { class: 32, pack: '32', label: '32 GB', roles: { router: ROUTER_BIG, writer: OLD_WRITER, coder: CODER_BIG, vision: 'PENDING', reasoning: BIG_C }, maxResidentGb: 18, context: 32768, concurrent: 3, status: 'measured', measuredOn: ['bench-32.json'] },
  ],
  models: [
    model(SMALL_A, 'acme-small-a-3b-gguf-i1-q4-k-m', { kind: 'abliterated', weights: W(2_000_000_000, 'small-a.gguf'), bench: [bench('bench-8.json', 60, 2.0, 90, 95, 90)] }),
    model(SMALL_B, 'acme-small-b-3b-gguf-q4-k-m', { license: 'mit', weights: W(2_100_000_000, 'small-b.gguf'), bench: [bench('bench-8.json', 55, 2.1, 70, 70, 70)] }),
    model(CODER_S, 'acme-qwen-coder-1.5b', { weights: W(1_200_000_000, 'coder-s.gguf'), bench: [bench('bench-8.json', 80, 1.2, 85, 60, 60)] }),
    model(ROUTER_BIG, 'acme-router-big-1.7b-gguf-q4-k-m', { kind: 'abliterated', weights: W(1_300_000_000, 'router-big.gguf'), bench: [bench('bench-32.json', 90, 1.8, 88, 96, 80)] }),
    model(OLD_WRITER, 'acme-old-writer-14b-gguf-q4-k-m', { weights: W(9_000_000_000, 'old-writer.gguf'), bench: [bench('bench-32.json', 30, 9.5, 80, 80, 80)] }),
    model(MID_D, 'acme-mid-d-8b-gguf-q4-k-m', { weights: W(5_200_000_000, 'mid-d.gguf'), bench: [bench('bench-32.json', 40, 5.6, 95, 95, 95), bench('bench-32.json', 41, 5.6, 95, 95, 95)] }),
    model(CODER_BIG, 'acme-big-coder-30b-gguf-i1-iq3-m', { weights: W(12_000_000_000, 'coder-big.gguf'), bench: [bench('bench-32.json', 50, 12.5, 90, 85, 88)] }),
    model(BIG_C, 'acme-big-c-27b-gguf-i1-iq4-xs', { kind: 'uncensored', license: 'llama3.1', weights: W(17_000_000_000, 'big-c.gguf'), bench: [bench('bench-32.json', 20, 16.5, 92, 90, 93)] }),
    model(EST_E, 'acme-est-e-9b-gguf-q4-k-m', { weights: W(6_000_000_000, 'est-e.gguf'), bench: [] }),
    model('local/imported-thing', 'local-imported-thing', { weights: W(1_000_000_000, 'x.gguf') }),
    model('hf.co/acme/Retired-R-7B-GGUF:Q4_K_M', 'acme-retired-r-7b-gguf-q4-k-m', { status: 'retired', weights: W(4_500_000_000, 'r.gguf'), bench: [bench('bench-16.json', 45, 4.6, 99, 99, 99)] }),
  ],
  bigOptions: [], applications: [], references: [], bench: ['bench-8.json', 'bench-32.json'],
};
const MAC32 = { ramGb: 36, chip: 'M3 Max', brand: 'Apple M3 Max', bandwidth: 400, model: 'Mac15,9' };
const MAC8 = { ramGb: 8, chip: 'M3', brand: 'Apple M3', bandwidth: 100, model: 'Mac15,3' };
const MAC16 = { ramGb: 16, chip: 'M2', brand: 'Apple M2', bandwidth: 100, model: 'Mac14,2' };
const fetchLib = async () => LIB;

/* ---------- (a) own class's picks on top ---------- */
const vm32 = await loadBrainChoices({ paths, mac: MAC32, fetchLibrary: fetchLib });
check('(a) 36 GB Mac resolves to class 32', vm32.device.class === 32, `got ${vm32.device.class}`);
check('(a) no library error on the happy path', vm32.libraryError === null);
const sugg32 = vm32.entries.filter((e) => e.suggested);
check('(a) suggested group is non-empty and leads the list', sugg32.length >= 4 && vm32.entries.slice(0, sugg32.length).every((e) => e.suggested), `suggested=${sugg32.map((e) => e.tag).join(',')}`);
check('(a) every suggested entry is a class-32 pick or proposal', sugg32.every((e) => e.pickRoles.length > 0));
check('(a) class 8 pick is NOT suggested on a class 32 Mac', !sugg32.some((e) => e.tag === SMALL_A));
check('(a) class 8 pick is still listed as available on 32 (it fits and is eligible)', vm32.entries.some((e) => e.tag === SMALL_A && !e.suggested));
const vm8 = await loadBrainChoices({ paths, mac: MAC8, fetchLibrary: fetchLib });
check('(a) 8 GB Mac gets its own pick suggested', vm8.entries.some((e) => e.tag === SMALL_A && e.suggested));
check('(a) class 32 pick is NOT suggested on an 8 GB Mac', !vm8.entries.some((e) => e.tag === BIG_C && e.suggested));

/* ---------- proposePicks rotation lands in suggested ---------- */
const midD32 = vm32.entries.find((e) => e.tag === MID_D);
check('rotation: measured challenger is suggested on 32', midD32?.suggested === true);
check('rotation: challenger is marked as a proposed change', midD32?.proposedChange === true);
check('rotation: the standing pick stays suggested too', vm32.entries.some((e) => e.tag === OLD_WRITER && e.suggested));

/* ---------- (b) oversize never offered to a small class ---------- */
check('(b) 17 GB model is absent entirely on class 8', !vm8.entries.some((e) => e.tag === BIG_C));
check('(b) 6 GB unmeasured model is absent on class 8 (budget 3.3)', !vm8.entries.some((e) => e.tag === EST_E));
check('(b) every class-8 offer fits the class budget or is a pick', vm8.entries.every((e) => e.suggested || e.sizeGb === null || e.sizeGb <= 3.3));
check('(b) local/ imports are never offered', !vm32.entries.some((e) => e.tag.startsWith('local/')) && !vm8.entries.some((e) => e.tag.startsWith('local/')));
check('(b) retired models are never offered', !vm32.entries.some((e) => /Retired/.test(e.tag)));

/* ---------- (c) measured outranks estimate ---------- */
const estE32 = vm32.entries.find((e) => e.tag === EST_E);
check('(c) unmeasured model is marked estimate with no score', estE32?.basis === 'estimate' && estE32?.score === null);
check('(c) measured model is marked measured with its roleScore', midD32?.basis === 'measured' && midD32?.score === 95, `score=${midD32?.score}`);
check('(c) measured entries sort before the estimate', vm32.entries.indexOf(midD32) < vm32.entries.indexOf(estE32));
const vm16 = await loadBrainChoices({ paths, mac: MAC16, fetchLibrary: fetchLib });
check('(c) on an estimate class the pick is suggested but marked estimate', vm16.entries.some((e) => e.tag === SMALL_B && e.suggested && e.basis === 'estimate'));

/* ---------- entry fields + installed/chosen marks ---------- */
const bigC32 = vm32.entries.find((e) => e.tag === BIG_C);
check('entry carries licence + redistributable flag', bigC32?.license === 'llama3.1' && bigC32?.redistributable === true);
check('entry carries size (measured resident figure when benched)', bigC32?.sizeGb === 16.5, `got ${bigC32?.sizeGb}`);
check('entry carries size from the library weights when unmeasured', estE32?.sizeGb === 6, `got ${estE32?.sizeGb}`);
check('modelSizeGb prefers the measured resident figure', modelSizeGb(LIB.models.find((m) => m.tag === MID_D)) === 5.6);
const vmInst = await loadBrainChoices({ paths, mac: MAC32, fetchLibrary: fetchLib, installedTags: new Set([BIG_C]) });
check('installed mark comes from the Ollama tag set', vmInst.entries.find((e) => e.tag === BIG_C)?.installed === true && vmInst.entries.find((e) => e.tag === MID_D)?.installed === false);

/* ---------- (d) selection persists through the existing path ---------- */
const held = selectBrain(paths, MID_D);
check('(d) selectBrain returns the tag now held', held === MID_D);
check('(d) the choice file holds the selected tag (models.mjs path)', readModelChoice(paths) === MID_D && fs.readFileSync(path.join(tmp, 'local-model.txt'), 'utf8').trim() === MID_D);
const vmChosen = await loadBrainChoices({ paths, mac: MAC32, fetchLibrary: fetchLib });
check('(d) the view-model reports the choice and marks the entry chosen', vmChosen.chosen === MID_D && vmChosen.entries.find((e) => e.tag === MID_D)?.chosen === true);

/* ---------- (e) fetch failure degrades to local, visibly ---------- */
const vmFail = await loadBrainChoices({ paths, mac: MAC16, fetchLibrary: async () => { throw new Error('the brain library is private from here: set KINGMAKER_LIBRARY_TOKEN'); }, installedTags: new Set(['qwen3:8b', 'custom/local-one:7b']) });
check('(e) the failure is visible on the result', typeof vmFail.libraryError === 'string' && vmFail.libraryError.includes('KINGMAKER_LIBRARY_TOKEN'));
check('(e) degraded list is exactly the installed brains', vmFail.entries.length === 2 && vmFail.entries.every((e) => e.installed), `got ${vmFail.entries.map((e) => e.tag).join(',')}`);
check('(e) catalog metadata rides the degraded entry when the tag matches', vmFail.entries.find((e) => e.tag === 'qwen3:8b')?.sizeGb === 5.2);

/* ---------- integration: the real buildLibrary() shape ---------- */
const realLib = buildLibrary({});
const real = brainChoices(realLib, { cls: 24 });
const picks24 = new Set(Object.values(PROFILES[24]).filter((t) => t && t !== 'PENDING'));
check('integration: buildLibrary() output feeds the picker without error', real.entries.length > 0);
check('integration: suggested on the real library = the class 24 profile picks', real.entries.filter((e) => e.suggested).every((e) => picks24.has(e.tag)) && picks24.size > 0 && real.entries.some((e) => e.suggested));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
