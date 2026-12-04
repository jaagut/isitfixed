import { test } from 'node:test';
import assert from 'node:assert/strict';
import { suggestions, epssPercent } from '../src/discovery.js';
import { defaultState, validateState } from '../src/state.js';
import { renderHome } from '../src/render/home.js';
import { DEFAULT_CONFIG } from '../src/api.js';

// Shaped like GET /api/discovery (values from the KEV catalog and EPSS scores of 2026-12-04).
const data = {
  enabled: true,
  windowDays: 14,
  checked: Date.parse('2026-12-04T15:00:00Z'),
  error: null,
  candidates: [
    {
      id: 'CVE-2026-129243',
      title: 'OSGeo GeoServer Incorrect Authorization Vulnerability',
      added: '2026-11-27',
      ransomware: false,
      epss: { score: 0.71195, percentile: 0.99419 },
    },
    {
      id: 'CVE-2026-125160',
      title: 'TYPO3 CMS Information Disclosure Vulnerability',
      added: '2026-11-30',
      ransomware: true,
      epss: null,
    },
  ],
};
const state = (extra = {}) => ({ ...defaultState(), ...extra });

test('suggests recent KEV additions newest first, without tracked, dismissed or invalid ones', () => {
  const list = suggestions(data, state());
  assert.deepEqual(
    list.map((x) => x.id),
    ['CVE-2026-125160', 'CVE-2026-129243'],
  );
  assert.equal(list[0].ransomware, true);
  assert.equal(list[1].epss.score, 0.71195);
  assert.deepEqual(
    suggestions(data, state({ cases: [{ id: 'CVE-2026-125160', products: [] }], dismissed: ['CVE-2026-129243'] })),
    [],
  );
  assert.deepEqual(suggestions(data, state({ suggest: false })), []);
  assert.deepEqual(
    suggestions({ candidates: [{ id: '<b>', added: '2026-11-30' }, { id: 'CVE-2026-1234' }, null] }, state()),
    [],
  );
});

test('saved settings are validated', () => {
  const s = validateState({ ...defaultState(), suggest: 8.5, dismissed: ['CVE-2026-1234', 'nope', 7] });
  assert.equal(s.suggest, true);
  assert.deepEqual(s.dismissed, ['CVE-2026-1234']);
  assert.equal(validateState({ ...defaultState(), suggest: false }).suggest, false);
});

test('labels', () => {
  assert.equal(epssPercent(0.0058), '0.6%');
  assert.equal(epssPercent(0.71195), '71%');
  assert.equal(epssPercent(0.05), '5%');
});

test('the overview shows suggestions with KEV and EPSS labelled, or nothing when off', () => {
  const ctx = (s, config = DEFAULT_CONFIG, list = data) => ({
    state: s,
    config,
    inventory: { data: null, error: null },
    discovery: { data: list, error: null },
    tmdsOn: false,
    busy: new Set(),
    now: Date.parse('2026-12-04T15:00:00Z'),
  });
  const html = renderHome(ctx(state()), null);
  assert.match(html, /Suggested CVEs/);
  assert.match(html, /data-track="CVE-2026-129243"/);
  assert.equal(html.match(/>Ransomware</g).length, 1);
  assert.match(html, /Added to KEV [^<]* · <span[^>]*>EPSS 71% predicted/);
  assert.match(html, /may not affect your systems/);
  const zone = process.env.TZ;
  process.env.TZ = 'Pacific/Kiritimati'; // UTC+14
  const date = new Date(2026, 10, 27).toLocaleDateString(undefined, {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  });
  assert.ok(renderHome(ctx(state()), null).includes(`Added to KEV ${date}`));
  if (zone === undefined) delete process.env.TZ;
  else process.env.TZ = zone;
  const empty = (extra) => renderHome(ctx(state(), DEFAULT_CONFIG, { ...data, candidates: [], ...extra }), null);
  assert.match(empty({}), /Nothing new right now/);
  assert.match(empty({ checked: null }), /Not checked yet/);
  assert.match(empty({ error: 'unavailable' }), /could not be refreshed/);
  assert.doesNotMatch(renderHome(ctx(state({ suggest: false })), null), /Suggested CVEs/);
  assert.doesNotMatch(renderHome(ctx(state(), { ...DEFAULT_CONFIG, discovery: false }), null), /Suggested CVEs/);
});
