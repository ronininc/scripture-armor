import test from 'node:test';
import assert from 'node:assert/strict';
import { attachBrainControls, BRAIN_PICKER_MARKUP } from '../brain-controls.mjs';

// DOM-lite fixture in the review-controls.test.mjs shape: q() hands out
// stub elements, document.createElement makes option stubs, and call()
// plays the dashboard routes from a script the test controls.
function element() {
  return {
    style: {}, value: '', hidden: false, textContent: '', disabled: false, dataset: {}, children: [],
    append(...kids) { this.children.push(...kids); },
    replaceChildren(...kids) { this.children = [...kids]; },
  };
}
function fixture(vm, selectResponder) {
  const elements = new Map(), requests = [], messages = [];
  const q = (selector) => { if (!elements.has(selector)) elements.set(selector, element()); return elements.get(selector); };
  const document = { createElement: () => element() };
  const call = async (route, options) => {
    requests.push({ route, options });
    if (route === '/api/brain/choices') return typeof vm === 'function' ? vm() : vm;
    if (route === '/api/brain/select') return selectResponder(JSON.parse(options.body));
    throw new Error('unexpected route ' + route);
  };
  const controls = attachBrainControls({ q, call, feedback: (m, isError) => messages.push({ m, isError }), refresh: async () => {}, document, window: {}, location: { search: '' } });
  return { q, requests, messages, controls };
}
const flush = () => new Promise((r) => setTimeout(r, 0));
const VM = {
  schema: 'kingmaker.brain-choices/1',
  device: { chip: 'Apple M3 Max', brand: 'M3 Max', ramGb: 36, class: 32, classLabel: '32 GB class' },
  classStatus: 'measured-on-this-class',
  chosen: 'acme/installed:7b',
  libraryError: null,
  entries: [
    { id: 'acme/installed:7b', tag: 'acme/installed:7b', slug: 'acme-installed', name: 'acme/installed:7b', roles: ['chat'], pickRoles: ['chat'], suggested: true, sizeGb: 4.7, basis: 'measured', weightsInLibrary: true, installed: true, chosen: true },
    { id: 'acme/library:30b', tag: 'acme/library:30b', slug: 'acme-library', name: 'acme/library:30b', roles: ['code'], pickRoles: [], suggested: false, sizeGb: 19, basis: 'estimate', weightsInLibrary: true, installed: false, chosen: false },
    { id: 'acme/sealed:1b', tag: 'acme/sealed:1b', slug: 'acme-sealed', name: 'acme/sealed:1b', roles: [], pickRoles: [], suggested: false, sizeGb: null, basis: 'estimate', weightsInLibrary: false, installed: false, chosen: false },
  ],
};

test('markup carries the panel contract: dropdown, pin action, pinned indicator, alert box', () => {
  assert.match(BRAIN_PICKER_MARKUP, /id="brainSelect"/);
  assert.match(BRAIN_PICKER_MARKUP, /id="brainPin"/);
  assert.match(BRAIN_PICKER_MARKUP, /id="brainPinned"/);
  assert.match(BRAIN_PICKER_MARKUP, /id="brainError"[^>]*role="alert"/);
});

test('choices paint one option per brain with name, role fit, size, and download state', async () => {
  const f = fixture(VM, () => ({ ok: true, chosen: 'acme/installed:7b' }));
  await flush();
  const options = f.q('#brainSelect').children;
  assert.equal(options.length, 3);
  assert.match(options[0].textContent, /acme\/installed:7b/);
  assert.match(options[0].textContent, /pick for chat/);
  assert.match(options[0].textContent, /4\.7 GB/);
  assert.match(options[0].textContent, /PINNED/);
  assert.match(options[1].textContent, /pull before pinning/);
  assert.match(options[2].textContent, /not downloadable yet/);
  assert.equal(f.q('#brainSelect').value, 'acme/installed:7b');
  assert.match(f.q('#brainPinned').textContent, /Pinned brain: acme\/installed:7b/);
  assert.match(f.q('#brainDevice').textContent, /M3 Max/);
  assert.equal(f.q('#brainError').hidden, true);
});

test('library failure is visible AND the installed-brains fallback still paints', async () => {
  const degraded = { ...VM, libraryError: 'library fetch failed: synthetic', chosen: '', entries: [VM.entries[0]] };
  const f = fixture(degraded, () => ({}));
  await flush();
  assert.equal(f.q('#brainError').hidden, false);
  assert.match(f.q('#brainError').textContent, /could not be read/);
  assert.match(f.q('#brainError').textContent, /synthetic/);
  assert.equal(f.q('#brainSelect').children.length, 1);
  assert.match(f.q('#brainSelect').children[0].textContent, /acme\/installed:7b/);
});

test('pin posts the selected tag to the select route and repaints the pinned state', async () => {
  let pinned = false;
  const vm = () => pinned
    ? { ...VM, chosen: 'acme/installed:7b' }
    : { ...VM, chosen: '', entries: VM.entries.map((e) => ({ ...e, chosen: false })) };
  const f = fixture(vm, ({ tag }) => { pinned = true; return { ok: true, chosen: tag }; });
  await flush();
  assert.match(f.q('#brainPinned').textContent, /No brain is pinned yet/);
  await f.q('#brainPin').onclick();
  const post = f.requests.find((r) => r.route === '/api/brain/select');
  assert.ok(post);
  assert.deepEqual(JSON.parse(post.options.body), { tag: 'acme/installed:7b' });
  assert.match(f.q('#brainPinned').textContent, /Pinned brain: acme\/installed:7b/);
  assert.match(f.q('#brainNote').textContent, /Pinned: acme\/installed:7b/);
});

test('selecting an uninstalled brain names the pull command instead of failing silently', async () => {
  const f = fixture(VM, () => ({}));
  await flush();
  f.q('#brainSelect').value = 'acme/library:30b';
  f.q('#brainSelect').onchange();
  assert.match(f.q('#brainNote').textContent, /kingmaker models library pull acme\/library:30b/);
  f.q('#brainSelect').value = 'acme/sealed:1b';
  f.q('#brainSelect').onchange();
  assert.match(f.q('#brainNote').textContent, /no downloadable weights/);
});

test('a refused pin surfaces the server error in the alert box', async () => {
  const f = fixture(VM, () => { throw new Error('acme/library:30b is in the Brain Library but is not on this Mac yet, so it cannot be pinned. Pull it first: kingmaker models library pull acme/library:30b'); });
  await flush();
  f.q('#brainSelect').value = 'acme/library:30b';
  await f.q('#brainPin').onclick();
  assert.equal(f.q('#brainError').hidden, false);
  assert.match(f.q('#brainError').textContent, /cannot be pinned/);
  assert.match(f.q('#brainError').textContent, /library pull/);
});
