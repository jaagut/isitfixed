// Suggested CVEs: the server's shared list of recent additions to CISA's Known Exploited
// Vulnerabilities catalog (GET /api/discovery), without CVEs this browser tracks or dismissed. Pure.
import { validId } from './data.js';

export const MAX_DISMISSED = 500;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v) => (typeof v === 'string' ? v : '');

/**
 * Recent KEV additions to show, newest first.
 * @returns {{id, title, added, ransomware, epss}[]}
 */
export function suggestions(data, state) {
  if (!state.suggest || !Array.isArray(data?.candidates)) return [];
  const skip = new Set([...state.cases.map((c) => c.id), ...(state.dismissed || [])]);
  return data.candidates
    .filter((c) => isObject(c) && validId(c.id) && !skip.has(c.id) && /^\d{4}-\d{2}-\d{2}$/.test(c.added))
    .map((c) => ({
      id: c.id,
      title: str(c.title),
      added: c.added,
      ransomware: c.ransomware === true,
      epss: isObject(c.epss) && Number.isFinite(c.epss.score) ? c.epss : null,
    }))
    .sort((a, b) => b.added.localeCompare(a.added) || a.id.localeCompare(b.id));
}

// EPSS is a probability; small values keep one decimal.
export const epssPercent = (score) => {
  const pct = score * 100;
  return `${pct < 10 ? pct.toFixed(1).replace(/\.0$/, '') : Math.round(pct)}%`;
};
