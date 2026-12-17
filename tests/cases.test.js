import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  hasCaseUpdate,
  recordUpdate,
  markCaseRead,
  removeCase,
  reinsertCase,
  sortedCases,
  recheckAt,
  recheckDelay,
  recheckDue,
} from '../src/cases.js';
test('a changed case moves to the top with a persistent unread indicator', () => {
  const state = {
    cases: [
      { id: 'CVE-2026-2222', created: 20 },
      { id: 'CVE-2026-1111', created: 10 },
    ],
    activity: [],
  };
  recordUpdate(state, 'CVE-2026-1111', 'Fix published', 30);
  const restored = JSON.parse(JSON.stringify(state));
  assert.equal(sortedCases(restored)[0].id, 'CVE-2026-1111');
  assert.equal(hasCaseUpdate(restored, restored.cases[1]), true);
  assert.equal(hasCaseUpdate(restored, restored.cases[0]), false);
  markCaseRead(restored, 'CVE-2026-1111');
  assert.equal(hasCaseUpdate(restored, restored.cases[1]), false);
  assert.equal(sortedCases(restored)[0].id, 'CVE-2026-1111');
  recordUpdate(restored, 'CVE-2026-2222', 'New evidence', 40);
  assert.equal(sortedCases(restored)[0].id, 'CVE-2026-2222');
});
test('legacy unread activity gets a sidebar indicator and opening clears only that case', () => {
  const state = {
    cases: [{ id: 'CVE-2026-1111' }, { id: 'CVE-2026-2222' }],
    activity: [
      { id: 'CVE-2026-1111', time: 10, unread: true },
      { id: 'CVE-2026-2222', time: 5, unread: true },
    ],
  };
  assert.ok(hasCaseUpdate(state, state.cases[0]));
  markCaseRead(state, 'CVE-2026-1111');
  assert.equal(hasCaseUpdate(state, state.cases[0]), false);
  assert.ok(hasCaseUpdate(state, state.cases[1]));
});

test('re-checks follow the server refresh schedule with a short jittered delay', () => {
  const minute = 60000,
    hour = 60 * minute,
    now = 10 * hour;
  const watched = { id: 'CVE-2026-1111', apiChecked: now - 20 * minute, cache: { nextRefresh: now + 10 * minute } };
  // Due a few minutes after the server's scheduled refresh; the timer adds up to two minutes of jitter.
  assert.equal(
    recheckDelay([watched], now, () => 0),
    13 * minute,
  );
  assert.equal(
    recheckDelay([watched], now, () => 1),
    15 * minute,
  );
  assert.equal(recheckDue(watched, now + 12 * minute), false);
  assert.equal(recheckDue(watched, now + 13 * minute), true);
  // Archived cases are not watched and never re-checked; no open cases means no timer.
  assert.equal(recheckDelay([{ ...watched, archived: 1 }], now), null);
  assert.equal(recheckDue({ ...watched, archived: 1 }, now + hour), false);
  // An overdue case is re-checked at once.
  assert.equal(
    recheckDelay([watched], now + hour, () => 0),
    0,
  );
});

test('re-checks fall back to hourly without a usable server schedule or after a failure', () => {
  const hour = 3600000,
    now = 10 * hour;
  // Saved before the server reported a schedule, or no longer watched.
  assert.equal(recheckAt({ apiChecked: now }), now + hour);
  assert.equal(recheckAt({ apiChecked: now, cache: { nextRefresh: null } }), now + hour);
  // A schedule that already passed (the server answered from a timed-out refresh) does not cause a retry loop.
  assert.equal(recheckAt({ apiChecked: now, cache: { nextRefresh: now - 1 } }), now + hour);
  // The last re-check failed: retry hourly instead of at once.
  assert.equal(recheckAt({ apiChecked: now - hour, attempted: now, cache: { nextRefresh: now - 1000 } }), now + hour);
});

test('a deleted case goes back to its place unless the ID was added again', () => {
  const state = { cases: [{ id: 'CVE-2026-1111' }, { id: 'CVE-2026-2222', archived: 5 }, { id: 'CVE-2026-3333' }] };
  assert.equal(removeCase(state, 'CVE-2026-9999'), null);
  const removed = removeCase(state, 'CVE-2026-2222');
  assert.deepEqual(
    state.cases.map((c) => c.id),
    ['CVE-2026-1111', 'CVE-2026-3333'],
  );
  assert.equal(reinsertCase(state, removed), true);
  assert.deepEqual(state.cases[1], { id: 'CVE-2026-2222', archived: 5 });

  const again = removeCase(state, 'CVE-2026-3333');
  state.cases.unshift({ id: 'CVE-2026-3333' });
  assert.equal(reinsertCase(state, again), false);
  assert.equal(state.cases.length, 3);
});
