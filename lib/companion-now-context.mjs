// Now-architecture routing/context metadata for companion intake and injection.
// These fields describe where a phone request came from and which local Ronin
// stack it targets. They never replace the human confirmation gate
// (RUN_ARSENAL_PASS + humanIntake: manual + intakeSource).

export const NOW_ANDROID_SOURCE = 'ronin-os-android-companion';
export const NOW_IPHONE_SOURCE = 'ronin-os-iphone-companion';
export const NOW_SOURCES = Object.freeze([NOW_ANDROID_SOURCE, NOW_IPHONE_SOURCE]);
export const NOW_TRANSPORTS = Object.freeze(['lan', 'headscale-mesh']);
export const NOW_STUDIO_STACKS = Object.freeze(['scripture-armor', 'solomon', 'kingmaker', 'launcher', 'studio']);
export const HUMAN_INTAKE_SOURCES = Object.freeze(['mobile-manual', 'manual-confirm', 'manual']);

const SLUG = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/;
const LOCAL_STACK_KEYS = Object.freeze(['openBot', 'hermes', 'skills', 'brain', 'repos']);

const header = (headers, name) => {
  const value = headers?.[name] ?? headers?.[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
};

export function isHumanIntakeSource(value) {
  return HUMAN_INTAKE_SOURCES.includes(String(value || ''));
}

export function humanGateSource(parsed = {}) {
  if (parsed.intakeSource) return String(parsed.intakeSource);
  if (isHumanIntakeSource(parsed.source)) return String(parsed.source);
  return '';
}

function optionalSlug(value, field) {
  if (value === undefined || value === null || value === '') return { ok: true, value: undefined };
  const text = String(value).trim();
  if (!SLUG.test(text)) return { ok: false, error: `${field} must be a short local identifier` };
  return { ok: true, value: text };
}

function parseLocalStack(value) {
  if (value === undefined || value === null || value === '') return { ok: true, value: undefined };
  let parsed = value;
  if (typeof value === 'string') {
    const text = value.trim();
    if (!text) return { ok: true, value: undefined };
    if (text.startsWith('{')) {
      try { parsed = JSON.parse(text); } catch { return { ok: false, error: 'localStack must be structured local metadata' }; }
    } else if (SLUG.test(text)) {
      return { ok: true, value: { repos: text } };
    } else {
      return { ok: false, error: 'localStack must be structured local metadata' };
    }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: 'localStack must be structured local metadata' };
  }
  const out = {};
  for (const [key, raw] of Object.entries(parsed)) {
    if (!LOCAL_STACK_KEYS.includes(key)) return { ok: false, error: `localStack.${key} is not a recognized local stack field` };
    const slug = optionalSlug(raw, `localStack.${key}`);
    if (!slug.ok) return slug;
    if (slug.value) out[key] = slug.value;
  }
  return { ok: true, value: Object.keys(out).length ? out : undefined };
}

function deferredValue(value) {
  if (value === undefined || value === null || value === '' || value === false || value === 'false' || value === 0 || value === '0') {
    return { ok: true, value: false };
  }
  return { ok: false, error: 'ronin-crm stays deferred' };
}

export function collectNowContext(parsed = {}, headers = {}, query = null) {
  const q = query && typeof query.get === 'function' ? query : null;
  const localHeader = header(headers, 'x-ronin-local-stack');
  return {
    source: parsed.source ?? header(headers, 'x-ronin-source') ?? q?.get('source') ?? undefined,
    transport: parsed.transport ?? header(headers, 'x-ronin-transport') ?? q?.get('transport') ?? undefined,
    studioStack: parsed.studioStack ?? header(headers, 'x-ronin-studio-stack') ?? q?.get('studioStack') ?? undefined,
    orosoluCrmRef: parsed.orosoluCrmRef ?? header(headers, 'x-ronin-orosolu-crm-ref') ?? q?.get('orosoluCrmRef') ?? undefined,
    homeNode: parsed.homeNode ?? header(headers, 'x-ronin-home-node') ?? q?.get('homeNode') ?? undefined,
    localStack: parsed.localStack ?? localHeader ?? q?.get('localStack') ?? undefined,
    deferred: parsed.deferred ?? header(headers, 'x-ronin-deferred') ?? q?.get('deferred') ?? undefined,
  };
}

export function nowContextPresent(input = {}) {
  return ['source', 'transport', 'studioStack', 'orosoluCrmRef', 'homeNode', 'localStack', 'deferred']
    .some((key) => input[key] !== undefined && input[key] !== null && input[key] !== '');
}

export function validateNowContext(input = {}, { required = false } = {}) {
  if (!required && !nowContextPresent(input)) return { ok: true, now: null };
  const source = String(input.source || '').trim();
  const transport = String(input.transport || '').trim();
  const studioStack = String(input.studioStack || '').trim();
  if (!NOW_SOURCES.includes(source)) return { ok: false, error: 'source must be a structured Ronin companion origin' };
  if (!NOW_TRANSPORTS.includes(transport)) return { ok: false, error: 'transport must be lan or headscale-mesh' };
  if (!NOW_STUDIO_STACKS.includes(studioStack)) return { ok: false, error: 'studioStack is not a recognized target service' };
  const crm = optionalSlug(input.orosoluCrmRef, 'orosoluCrmRef');
  if (!crm.ok) return crm;
  const home = optionalSlug(input.homeNode, 'homeNode');
  if (!home.ok) return home;
  const local = parseLocalStack(input.localStack);
  if (!local.ok) return local;
  const deferred = deferredValue(input.deferred);
  if (!deferred.ok) return deferred;
  const now = {
    source,
    transport,
    studioStack,
    deferred: false,
  };
  if (crm.value) now.orosoluCrmRef = crm.value;
  if (home.value) now.homeNode = home.value;
  if (local.value) now.localStack = local.value;
  return { ok: true, now };
}

export function androidCompanionUa(ua) {
  return /ScriptureArmorCompanion/i.test(String(ua || ''));
}
