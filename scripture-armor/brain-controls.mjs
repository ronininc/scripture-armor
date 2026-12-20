// The Brain Library panel: a dropdown over the Kingmaker Brain Library
// picker view-model (lib/brain-picker.mjs, kingmaker.brain-choices/1), served
// by the dashboard routes /api/brain/choices and /api/brain/select. The page
// never invents brain state: every row, the pinned indicator, and every
// degraded state below comes from the view-model the route returns, and a
// pin is written server-side through the picker's selectBrain() — the same
// saveModelChoice() path `kingmaker models use` writes. Degraded states are
// VISIBLE by construction: a library read failure lands in the section's own
// alert box while the installed-brains fallback still paints, and a brain
// whose weights are not on this Mac yet says so on its row and in the note
// under the dropdown, naming the pull command, instead of failing silently
// when pinned.
export const BRAIN_PICKER_MARKUP = `<section class="panel brain-library" aria-label="Brain Library"><h3>BRAIN LIBRARY</h3><style>
.brain-library select{max-width:100%}
.brain-library .brain-error{border:1px solid #8b3e31;border-left:6px solid #ff5a4e;background:#29110d;color:#ffb4a6;border-radius:8px;padding:10px 12px;line-height:1.45;font-weight:600}
</style><p>The local lane's brain comes from the Kingmaker Brain Library — the library's own picks for this Mac first, measured fits before estimates. Pinning writes the same choice <code>kingmaker models use</code> writes; it takes effect when Kingmaker next starts.</p><p id="brainDevice"></p><p id="brainPinned" role="status"></p><div class="member-fields"><select id="brainSelect" aria-label="Brain from the Kingmaker Brain Library"></select></div><div class="checkout"><button id="brainPin" type="button">PIN THIS BRAIN</button><button id="brainRefresh" type="button">REFRESH LIST</button></div><p id="brainNote" role="status" aria-live="polite"></p><p id="brainError" class="brain-error" role="alert" hidden></p></section>`;

export function attachBrainControls({ q, call, feedback, refresh, document, window, location }) {
  let brainVm = null;
  const note = (message) => { const el = q('#brainNote'); if (el) el.textContent = message || ''; };
  // Brain failures get the review panel's loud box: they stay on screen
  // until a new load or pin attempt replaces them — never cleared by the
  // page's 3-second refresh, never swallowed.
  const showBrainError = (message) => {
    const el = q('#brainError'); if (!el) return;
    el.textContent = message || '';
    el.hidden = !message;
    el.dataset.read = message ? '1' : '';
  };
  const clearBrainError = () => showBrainError('');
  function entryLabel(entry) {
    const fit = entry.pickRoles && entry.pickRoles.length ? 'pick for ' + entry.pickRoles.join('/') : (entry.roles && entry.roles.length ? entry.roles.join('/') : 'no role fit recorded');
    const size = entry.sizeGb != null ? entry.sizeGb + ' GB' : 'size unknown';
    const state = entry.chosen ? 'PINNED' : entry.installed ? 'on this Mac' : (entry.weightsInLibrary ? 'in the library — pull before pinning' : 'not downloadable yet');
    return entry.name + ' — ' + fit + ' · ' + size + ' · ' + state;
  }
  function selectedEntry() {
    const sel = q('#brainSelect'); if (!sel || !brainVm) return null;
    return (brainVm.entries || []).find((entry) => entry.tag === sel.value) || null;
  }
  function paintSelectionNote() {
    const entry = selectedEntry();
    if (!entry) { note(''); return; }
    if (entry.chosen) note(entry.name + ' is the pinned brain.');
    else if (entry.installed) note(entry.name + ' is on this Mac. PIN THIS BRAIN makes it the local lane\'s brain.');
    else if (entry.weightsInLibrary) note(entry.name + ' is not on this Mac yet. Pull it first: kingmaker models library pull ' + entry.tag + ' — then refresh the list and pin it.');
    else note(entry.name + ' has no downloadable weights in the library yet, so it cannot be pulled or pinned.');
  }
  function paintBrains(vm) {
    brainVm = vm;
    const sel = q('#brainSelect');
    if (sel) {
      if (typeof sel.replaceChildren === 'function') sel.replaceChildren();
      for (const entry of vm.entries || []) {
        const opt = document.createElement('option');
        opt.value = entry.tag;
        opt.textContent = entryLabel(entry);
        sel.append(opt);
      }
      if (vm.chosen) sel.value = vm.chosen;
      else if (!(vm.entries || []).some((entry) => entry.tag === sel.value)) sel.value = (vm.entries || [])[0]?.tag || '';
    }
    const pinned = q('#brainPinned');
    if (pinned) pinned.textContent = vm.chosen
      ? 'Pinned brain: ' + vm.chosen + ' — the local lane loads it when Kingmaker starts.'
      : 'No brain is pinned yet. The local lane uses its default until you pin one.';
    const device = q('#brainDevice');
    if (device) device.textContent = vm.device
      ? 'For this Mac: ' + (vm.device.brand || vm.device.chip || 'Apple silicon') + (vm.device.ramGb ? ' · ' + vm.device.ramGb + ' GB' : '') + ' · class ' + (vm.device.classLabel || vm.device.class) + (vm.classStatus ? ' · ' + vm.classStatus : '')
      : '';
    if (vm.libraryError) showBrainError('The Brain Library could not be read (' + vm.libraryError + '). Showing the brains already on this Mac.');
    else if (!(vm.entries || []).length) showBrainError('The Brain Library list is empty for this Mac.');
    paintSelectionNote();
  }
  async function loadBrains() {
    clearBrainError();
    note('Reading the Brain Library…');
    try {
      paintBrains(await call('/api/brain/choices'));
    } catch (error) {
      showBrainError(error.message);
      note('');
    }
  }
  const pinButton = q('#brainPin');
  if (pinButton) pinButton.onclick = async () => {
    const entry = selectedEntry();
    if (!entry) { feedback('Choose a brain from the list first.', true); return; }
    clearBrainError();
    pinButton.disabled = true;
    try {
      const result = await call('/api/brain/select', { method: 'POST', body: JSON.stringify({ tag: entry.tag }) });
      await loadBrains();
      note('Pinned: ' + result.chosen + '. It takes effect when Kingmaker next starts.');
    } catch (error) {
      showBrainError(error.message);
    } finally {
      pinButton.disabled = false;
    }
  };
  const refreshButton = q('#brainRefresh');
  if (refreshButton) refreshButton.onclick = () => loadBrains();
  const select = q('#brainSelect');
  if (select) select.onchange = () => paintSelectionNote();
  loadBrains();
  return { loadBrains, paintBrains };
}

export const BRAIN_PICKER_SCRIPT = '(' + attachBrainControls.toString() + ')({q,call,feedback,refresh,document,window,location});';
