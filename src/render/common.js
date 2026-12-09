// Markup shared by the sidebar, the home page and the case page. Functions
// return HTML strings; every dynamic value is escaped here.
import { PRODUCTS, VENDORS, summary } from '../data.js';
import { rowAssessment, rowReady, rowStatus, shortName } from '../rows.js';
import { kernelSupport, productInventory, isKernelFix, kernelFamilies } from '../tmds.js';
import { esc, icons } from '../util.js';

export const STATUS_ORDER = ['affected', 'fix_available', 'inconclusive', 'unaffected', 'unknown'];
export const labels = {
  affected: 'Affected',
  inconclusive: 'Inconclusive',
  unknown: 'No data',
  fixed: 'Fix published',
  fix_available: 'Fix available',
  unaffected: 'Not affected',
};
export const statusSymbols = { affected: '!', fix_available: '↑', inconclusive: '?', unaffected: '✓', unknown: '–' };
export const badge = (s, label = labels[s]) => `<span class="status ${s}"><span class="dot"></span>${label}</span>`;

export const selected = (c) => PRODUCTS.filter((p) => c.products.includes(p.id));
export const sum = (record, cvss) => summary(record, cvss || '3.1');

export function statusCounts(c, products) {
  const counts = Object.fromEntries(STATUS_ORDER.map((s) => [s, 0]));
  for (const p of products) counts[rowStatus(c, p)]++;
  return counts;
}
export function caseStatus(c) {
  if (!c.record && !c.vendorData) return 'unknown';
  const counts = statusCounts(c, selected(c));
  return STATUS_ORDER.find((s) => counts[s]) || 'unknown';
}
export function statusDescription(c) {
  const counts = statusCounts(c, selected(c));
  return (
    STATUS_ORDER.filter((s) => counts[s])
      .map((s) => `${counts[s]} ${labels[s].toLowerCase()}`)
      .join(', ') || 'No OS versions selected'
  );
}
// One bar segment per status. The bar names the status (shown when the card opens); above it, one
// logo per OS version with that version as its tooltip.
function statusSegment(status, products) {
  const versions = products.map(shortName);
  const discs = products.map(
    (p, i) => `<span class="stack-logo" data-tip="${esc(versions[i])}">${logo(p.family)}</span>`,
  );
  const ticks = '<span></span>'.repeat(products.length);
  const compact = status === 'fix_available' ? 'Fix' : statusSymbols[status];
  return [
    `<span class="status-seg ${status}" data-flex="${products.length}" role="group" aria-label="${esc(`${labels[status]}: ${versions.join(', ')}`)}">`,
    `<span class="seg-logos" aria-hidden="true">${discs.join('')}</span>`,
    `<span class="seg-fill" aria-hidden="true" title="${labels[status]}"><span class="seg-ticks">${ticks}</span><span class="seg-label"><span class="seg-full-label">${labels[status]}</span><span class="seg-short-label">${compact}</span><span class="seg-symbol">${statusSymbols[status]}</span></span></span>`,
    '</span>',
  ].join('');
}
// Status bar for a case: one segment per status in STATUS_ORDER, proportional to its OS versions,
// with one slot (and logo) per version. "No data" is left out unless nothing else is known.
// Segment sizes come from data-flex after rendering (no inline styles under the CSP).
export function statusBar(c, { showChecked = false } = {}) {
  const products = selected(c);
  if (!products.length) return '';
  const groups = Object.fromEntries(STATUS_ORDER.map((status) => [status, []]));
  for (const product of products) groups[rowStatus(c, product)].push(product);
  let shown = STATUS_ORDER.filter((s) => groups[s].length);
  if (shown.length > 1) shown = shown.filter((s) => s !== 'unknown');
  const checked = showChecked
    ? `<small class="status-checked" data-checked-at="${Number(c.apiChecked || c.checked) || 0}"></small>`
    : '';
  const segments = shown.map((s) => statusSegment(s, groups[s])).join('');
  return `<span class="status-meter"><span class="status-bar">${segments}</span>${checked}</span>`;
}
export function cvssChip(s) {
  if (s.score == null) return '';
  const severity = esc(s.severity.toLowerCase());
  return `<span class="cvss ${severity}" title="CVSS ${esc(s.cvssVersion)} · ${severity}">${esc(s.score.toFixed(1))}</span>`;
}

// Suggest archiving once every selected OS version is settled (every package entry fixed
// or not affected), and any kernel fix is not waiting on TMDS support.
const settledEntry = (e) => e.status === 'fixed' || e.status === 'unaffected' || Boolean(e.fix?.length);
export function archiveHint(c, { tmdsOn = false, inventory = null, busy = null } = {}) {
  if (c.archived || c.error || busy?.has?.(c.id)) return null;
  if (!c.record && !c.vendorData) return null;
  if (c.record?.cveMetadata?.state === 'REJECTED') return null;
  const products = selected(c);
  if (!products.length) return null;
  let hasFix = false;
  for (const p of products) {
    if (!rowReady(c, p)) return null;
    const row = rowAssessment(c, p);
    if (row.status !== 'fix_available' && row.status !== 'unaffected') return null;
    if (row.assessment.evidence.some((e) => !settledEntry(e))) return null;
    if (row.status === 'fix_available') {
      hasFix = true;
      if (tmdsOn && kernelFamilies.includes(p.family)) {
        const kernels = row.fixes.filter(isKernelFix);
        if (kernels.length) {
          if (!inventory?.data || !(inventory.data.checked || inventory.data.ksp?.checked)) return null;
          const t = kernelSupport(p.family, kernels, productInventory(inventory.data, p.id));
          if (t.status !== 'supported' && t.status !== 'none') return null;
        }
      }
    }
  }
  return hasFix ? 'fixed' : 'unaffected';
}

// Case actions sit alongside the case-opening button.
const iconButton = (attrs, label, icon, title = label) =>
  `<button type="button" ${attrs} aria-label="${label}" title="${title}">${icon}</button>`;
export function archiveCaseAction(c, hint = null) {
  const action = c.archived ? 'Unarchive' : 'Archive';
  const tip =
    hint === 'fixed'
      ? 'All affected OS versions have a fix — archive'
      : hint === 'unaffected'
        ? 'Not affected on selected OS versions — archive'
        : action;
  const cls = hint ? `archive-case-action archive-hint-btn ${hint}` : 'archive-case-action';
  return iconButton(
    `class="${cls}" data-archive="${c.id}"`,
    `${action} ${c.id}`,
    c.archived ? icons.unarchive : icons.archive,
    tip,
  );
}
export function caseActions(c, hint = null) {
  return [
    '<span class="case-actions">',
    iconButton(`data-share="${c.id}"`, `Share ${c.id}`, icons.share, 'Share'),
    archiveCaseAction(c, hint),
    iconButton(`class="delete-case" data-delete="${c.id}"`, `Delete ${c.id}`, icons.trash, 'Delete'),
    '</span>',
  ].join('');
}

export const logo = (family) =>
  `<img class="vendor-logo logo-${family}" src="/assets/logos/${VENDORS.find((v) => v.id === family)?.logo || family}.svg" alt="" width="28" height="28">`;
