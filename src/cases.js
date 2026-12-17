import { HOUR } from './util.js';

export function hasCaseUpdate(state, c) {
  return Boolean(c.hasUpdate || state.activity.some((a) => a.id === c.id && a.unread));
}
export function recordUpdate(state, id, text, time = Date.now()) {
  const c = state.cases.find((c) => c.id === id);
  if (c) {
    c.updatedAt = time;
    c.hasUpdate = true;
  }
  state.activity.unshift({ id, text, time, unread: true });
  state.activity = state.activity.slice(0, 100);
}
export function markCaseRead(state, id) {
  const c = state.cases.find((c) => c.id === id);
  if (c) c.hasUpdate = false;
  state.activity.filter((a) => a.id === id).forEach((a) => (a.unread = false));
}
// Deleting returns what undoing needs: the case and its place in the list.
export function removeCase(state, id) {
  const index = state.cases.findIndex((c) => c.id === id);
  return index < 0 ? null : { c: state.cases.splice(index, 1)[0], index };
}
// Puts a deleted case back where it was, unless a case with that ID was added since.
export function reinsertCase(state, { c, index }) {
  if (state.cases.some((x) => x.id === c.id)) return false;
  state.cases.splice(Math.min(index, state.cases.length), 0, c);
  return true;
}
export function sortedCases(state) {
  const latest = (c) =>
    Math.max(c.updatedAt || 0, c.created || 0, ...state.activity.filter((a) => a.id === c.id).map((a) => a.time || 0));
  return [...state.cases].sort((a, b) => latest(b) - latest(a));
}
// Appearance setting: 'system' follows the OS; unknown values fall back to it.
export const THEMES = ['system', 'light', 'dark'];
export const validTheme = (theme) => (THEMES.includes(theme) ? theme : 'system');

// Automatic re-checks read the server cache a few minutes after the server's scheduled refresh of a case
// (`cache.nextRefresh`), so its changes show up without a reload. Without a usable schedule, or after a failed
// re-check, they fall back to hourly.
const SETTLE = 3 * 60000;
const JITTER = 2 * 60000;
export function recheckAt(c) {
  const checked = c.apiChecked || 0;
  if ((c.attempted || 0) > checked) return c.attempted + HOUR;
  const next = c.cache?.nextRefresh;
  return Number.isFinite(next) && next > checked ? next + SETTLE : checked + HOUR;
}
export const recheckDue = (c, now = Date.now()) => !c.archived && now >= recheckAt(c);
// Milliseconds until the next re-check of the open cases (null without any), jittered so that browsers watching the
// same CVE do not all ask at once.
export function recheckDelay(cases, now = Date.now(), random = Math.random) {
  const times = cases.filter((c) => !c.archived).map(recheckAt);
  if (!times.length) return null;
  return Math.max(0, Math.min(...times) - now) + Math.round(random() * JITTER);
}
