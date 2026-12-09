// Home page: hero with the open-case form, status filters, case lists,
// recent activity and (with TMDS enabled) the TMDS inventory status. Pure.
import { esc, ago, plural } from '../util.js';
import { suggestions, epssPercent } from '../discovery.js';
import { hasCaseUpdate } from '../cases.js';
import {
  STATUS_ORDER,
  labels,
  statusSymbols,
  sum,
  caseStatus,
  statusDescription,
  statusBar,
  archiveCaseAction,
  archiveHint,
  cvssChip,
} from './common.js';

const EXAMPLES = ['CVE-2024-3094', 'CVE-2024-6387', 'CVE-2024-1086', 'CVE-2024-21338'];

function howItWorks(tmdsOn) {
  const steps = [
    [
      'Open a case',
      'One CVE, checked against Red Hat, SUSE, Debian, Ubuntu, Alpine, Arch Linux, AlmaLinux, Rocky Linux, Oracle and Microsoft sources.',
    ],
    [
      'See what to do',
      `Status, fixed builds and mitigations per OS version, each linked to its vendor source${tmdsOn ? ', plus Trend Micro Deep Security kernel support' : ''}.`,
    ],
    ['Stay informed', 'Cases are re-checked hourly. You hear about changes you can act on, not about every edit.'],
  ];
  return [
    '<section class="panel home-how"><h2>How it works</h2><ol>',
    ...steps.map(([title, text]) => `<li><strong>${title}</strong><span>${text}</span></li>`),
    '</ol></section>',
  ].join('');
}

function homeCaseRow(c, ctx) {
  const s = sum(c.record, ctx.state.cvss);
  const update = hasCaseUpdate(ctx.state, c) ? '<span class="case-update">New</span>' : '';
  return [
    '<div class="home-case-entry">',
    `<button type="button" class="home-case" data-case="${c.id}">`,
    '<span class="home-case-main">',
    `<span class="home-case-id">${c.id}${cvssChip(s)}${update}</span>`,
    `<small>${esc(c.record ? s.title : c.savedTitle || 'Awaiting lookup')}</small>`,
    '</span>',
    '<span class="home-case-meta">',
    // The status breakdown shows the same counts visually; screen readers get them as text.
    `<span class="visually-hidden">${esc(statusDescription(c))}</span>`,
    statusBar(c),
    `<small>Checked ${ago(c.apiChecked || c.checked, ctx.now)}</small>`,
    '</span>',
    '</button>',
    // Top right like the sidebar's actions, shown on hover, so it never moves with the meter.
    `<span class="case-actions">${archiveCaseAction(c, archiveHint(c, ctx))}</span>`,
    '</div>',
  ].join('');
}

// What Is It Fixed is, shown to every visitor.
export const tagline = (tmdsOn) =>
  `Check whether a vulnerability is fixed for the OS versions you run — vendor status, fixed packages${tmdsOn ? ' and Trend Micro Deep Security kernel support' : ' and mitigations'}, in one place.`;

function heroTitle(open, attention, statuses, ctx) {
  const n = attention.length;
  if (!open.length) return 'Check a vulnerability';
  if (n) return `${plural(n, 'case')} need${n > 1 ? '' : 's'} a look`;
  // "All clear" only once every open case has been looked up and has a vendor verdict.
  if (open.some((c) => ctx.busy.has(c.id) || (!c.record && !c.vendorData))) return 'Checking your cases…';
  if (open.every((c) => statuses.get(c) === 'unknown')) return 'No vendor verdicts yet';
  return 'All clear for now';
}

function homeHero(open, attention, statuses, ctx) {
  const title = heroTitle(open, attention, statuses, ctx);
  const examples = EXAMPLES.map(
    (id) => `<button type="button" class="example" data-example="${id}">${id}</button>`,
  ).join('');
  return [
    '<section class="home-hero"><div>',
    `<h1>${title}</h1>`,
    `<p class="home-tagline">${esc(tagline(ctx.tmdsOn))}</p>`,
    open.length ? '' : '<p class="home-lede">Paste a CVE ID or any advisory link to open a case.</p>',
    '<div id="home-case-entry-slot"></div>',
    open.length ? '' : `<p class="home-examples">Try ${examples}</p>`,
    '</div></section>',
  ].join('');
}

function homeStats(counts, filter, open, state) {
  const stat = (s) =>
    [
      `<button type="button" class="home-stat ${s} ${counts[s] ? '' : 'empty'}" data-filter="${s}" aria-pressed="${filter === s}" ${counts[s] || filter === s ? '' : 'disabled'}>`,
      `<span class="case-status ${s}" aria-hidden="true">${statusSymbols[s]}</span>`,
      `<strong>${counts[s]}</strong>`,
      `<span>${labels[s]}</span>`,
      '</button>',
    ].join('');
  return `<div class="home-totals"><span>${plural(open.length, 'open case')}</span><span>${plural(state.products.length, 'default OS version')}</span><span>${plural(state.cases.filter((c) => c.archived).length, 'archived case')}</span></div><div class="home-stats" role="group" aria-label="Filter cases by status">${STATUS_ORDER.map(stat).join('')}</div>`;
}

const homeList = (heading, cases, ctx, empty = '') =>
  `<section class="panel home-list"><h2>${heading}</h2>${cases.map((c) => homeCaseRow(c, ctx)).join('') || empty}</section>`;

function homeActivity(ctx) {
  const item = (a) =>
    [
      `<button type="button" class="activity-item" data-case="${esc(a.id)}">`,
      `<span>${esc(a.id)}</span><small>${esc(a.text)}</small><small>${ago(a.time, ctx.now)}</small>`,
      '</button>',
    ].join('');
  const items =
    ctx.state.activity.slice(0, 6).map(item).join('') ||
    '<p class="muted">Actionable changes to your cases appear here.</p>';
  return `<section class="panel home-side"><h2>Recent activity</h2>${items}</section>`;
}

// Agent and KSP inventory status; hidden when TMDS is off.
function homeInventory(ctx) {
  if (!ctx.tmdsOn) return '';
  const { data, error } = ctx.inventory;
  let agent, ksp;
  if (!data) agent = ksp = error ? 'Unavailable right now.' : 'Loading…';
  else {
    const builds = Object.values(data.products || {}).reduce((n, r) => n + r.length, 0);
    const checked = data.checked ?? data.attempted;
    agent = builds
      ? `${plural(builds, 'bundled agent build')}, checked ${ago(checked, ctx.now)}.`
      : 'The first inventory can take a few minutes.';
    if (data.error) agent += ' The last refresh failed.';
    const k = data.ksp;
    if (!k) ksp = 'Not provided by this server.';
    else {
      const packages = Object.values(k.products || {}).reduce((n, r) => n + r.length, 0);
      ksp = packages
        ? `${plural(packages, 'package')}${k.pageUpdated ? `, list of ${k.pageUpdated}` : ''}.`
        : 'Not loaded yet.';
      if (k.error) ksp += ' The last refresh failed.';
    }
  }
  return [
    '<section class="panel home-side home-tmds"><h2>Trend Micro Deep Security</h2>',
    '<dl>',
    `<div><dt>Agent inventory</dt><dd>${esc(agent)}</dd></div>`,
    `<div><dt>Kernel Support Packages</dt><dd>${esc(ksp)}</dd></div>`,
    '</dl>',
    '<p class="muted">Kernel fixes are matched against kernels bundled in Deep Security Agent 20 LTS and the published Kernel Support Package list.</p>',
    '</section>',
  ].join('');
}

const SHOWN_SUGGESTIONS = 6;
// KEV dates are calendar days (no time zone), so they are formatted as given, not in local time.
const kevDay = (d) =>
  new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  });

function suggestionRow(x) {
  const badge = x.ransomware
    ? '<span class="kev-badge" title="CISA knows of use in ransomware campaigns">Ransomware</span>'
    : '';
  const facts = [
    `Added to KEV ${esc(kevDay(x.added))}`,
    x.epss
      ? `<span title="FIRST EPSS: predicted probability of exploitation in the next 30 days. A prediction, not evidence.">EPSS ${esc(epssPercent(x.epss.score))} predicted</span>`
      : '',
  ].filter(Boolean);
  return [
    '<div class="suggestion">',
    '<div class="suggestion-main">',
    `<span class="home-case-id">${x.id}${badge}</span>`,
    `<small>${esc(x.title || 'No title published')}</small>`,
    `<small class="suggestion-facts">${facts.join(' · ')}</small>`,
    '</div>',
    '<div class="suggestion-actions">',
    `<button type="button" data-track="${x.id}" aria-label="Track ${x.id}">Track</button>`,
    `<button type="button" class="suggestion-dismiss" data-dismiss="${x.id}" aria-label="Dismiss ${x.id}" title="Dismiss">×</button>`,
    '</div>',
    '</div>',
  ].join('');
}

// Recent KEV additions worth tracking; hidden when suggestions are off here or on the server.
function homeSuggestions(ctx) {
  const { state, config, discovery } = ctx;
  if (!config.discovery || !state.suggest || !discovery) return '';
  const { data, error } = discovery;
  let body;
  if (!data) body = `<p class="muted home-empty">${error ? 'Unavailable right now.' : 'Loading…'}</p>`;
  else {
    const list = suggestions(data, state);
    const rows = list.slice(0, SHOWN_SUGGESTIONS).map(suggestionRow).join('');
    const more = list.length - SHOWN_SUGGESTIONS;
    body =
      rows +
      (more > 0
        ? `<details class="suggestion-more" data-detail="suggestions"><summary>${plural(more, 'more suggestion')}</summary>${list.slice(SHOWN_SUGGESTIONS).map(suggestionRow).join('')}</details>`
        : '');
    if (!list.length)
      body = `<p class="muted home-empty">${
        data.error
          ? 'Suggestions could not be refreshed right now.'
          : data.checked
            ? 'Nothing new right now.'
            : 'Not checked yet.'
      }</p>`;
  }
  const days = Number(data?.windowDays) || 14;
  return [
    '<section class="panel home-list home-suggestions"><h2>Suggested CVEs</h2>',
    `<p class="muted suggestion-intro">Known to be exploited: CVEs that CISA added to its Known Exploited Vulnerabilities catalog in the last ${days} days. They may not affect your systems; track one to see what your vendors say.</p>`,
    body,
    '</section>',
  ].join('');
}

export function renderHome(ctx, filter) {
  const { state } = ctx;
  const open = state.cases.filter((c) => !c.archived),
    counts = Object.fromEntries(STATUS_ORDER.map((s) => [s, 0]));
  const statuses = new Map(open.map((c) => [c, caseStatus(c)]));
  open.forEach((c) => counts[statuses.get(c)]++);
  const rank = (c) => STATUS_ORDER.indexOf(statuses.get(c)) * 100 - (sum(c.record, state.cvss).score || 0);
  const attention = open
    .filter((c) => ['affected', 'fix_available', 'inconclusive'].includes(statuses.get(c)) || hasCaseUpdate(state, c))
    .sort((a, b) => Number(hasCaseUpdate(state, b)) - Number(hasCaseUpdate(state, a)) || rank(a) - rank(b));
  const rest = open.filter((c) => !attention.includes(c));
  let lists;
  if (filter) {
    const filtered = open.filter((c) => statuses.get(c) === filter).sort((a, b) => rank(a) - rank(b));
    const clear = `<button type="button" class="text-button clear-filter" data-filter="${filter}">Show all</button>`;
    lists = homeList(
      `${labels[filter]} ${clear}`,
      filtered,
      ctx,
      '<p class="muted home-empty">No cases with this status.</p>',
    );
  } else {
    lists =
      (attention.length ? homeList('Needs attention', attention, ctx) : '') +
      (rest.length ? homeList(attention.length ? 'Other cases' : 'Your cases', rest, ctx) : '');
  }
  return [
    homeHero(open, attention, statuses, ctx),
    open.length ? homeStats(counts, filter, open, state) : '',
    '<div class="home-grid">',
    `<div>${lists}${open.length ? '' : howItWorks(ctx.tmdsOn)}${homeSuggestions(ctx)}</div>`,
    `<aside>${homeActivity(ctx)}${homeInventory(ctx)}</aside>`,
    '</div>',
  ].join('');
}
