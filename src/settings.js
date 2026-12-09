// Settings dialog: appearance, default OS versions and order, severity,
// updates and notifications, TMDS, backup. The app passes accessors because
// restoring a backup replaces the state object.
import { CVSS_VERSIONS } from './data.js';
import { validTheme } from './cases.js';
import { validateState, MAX_OPEN_CASES } from './state.js';
import { choices, orderedVendors } from './render/case.js';

const $ = (s) => document.querySelector(s);

// "All" chip of an OS row: selects every version of that OS, or clears them when all are selected.
export function toggleAllVersions(button) {
  const boxes = [...button.closest('.version-choices').querySelectorAll('input[type="checkbox"]')];
  const select = !boxes.every((b) => b.checked);
  for (const box of boxes) box.checked = select;
}

// Wires an OS chooser: its versions are the default selection, its rows can be dragged or
// moved with the arrow keys to set the OS order. Returns the function that renders it.
function osChooser(el, app) {
  function render(focus) {
    el.innerHTML = choices(app.getState(), app.getState().products, true);
    if (focus) el.querySelector(focus)?.focus();
  }
  function moveVendors(ids, id) {
    app.getState().osOrder = ids;
    app.save();
    render(`[data-handle="${id}"]`);
    app.render();
  }
  el.onpointerdown = (e) => {
    const handle = e.target.closest('[data-handle]');
    if (!handle || e.button !== 0) return;
    // Window listeners: moving the row in the DOM releases pointer capture.
    e.preventDefault();
    handle.focus();
    const row = handle.closest('.vendor-choice'),
      stop = new AbortController();
    row.classList.add('dragging');
    el.classList.add('sorting');
    window.addEventListener(
      'pointermove',
      (ev) => {
        const next = [...el.querySelectorAll('.vendor-choice:not(.dragging)')].find((r) => {
          const b = r.getBoundingClientRect();
          return ev.clientY < b.top + b.height / 2;
        });
        if (next !== row.nextElementSibling) el.insertBefore(row, next || null);
      },
      { signal: stop.signal },
    );
    const end = () => {
      stop.abort();
      row.classList.remove('dragging');
      el.classList.remove('sorting');
      const order = [...el.querySelectorAll('.vendor-choice')].map((r) => r.dataset.vendor);
      moveVendors(order, handle.dataset.handle);
    };
    window.addEventListener('pointerup', end, { signal: stop.signal });
    window.addEventListener('pointercancel', end, { signal: stop.signal });
  };
  el.onkeydown = (e) => {
    const handle = e.target.closest('[data-handle]');
    if (!handle || !['ArrowUp', 'ArrowDown'].includes(e.key)) return;
    e.preventDefault();
    const ids = orderedVendors(app.getState()).map((v) => v.id),
      i = ids.indexOf(handle.dataset.handle),
      j = i + (e.key === 'ArrowUp' ? -1 : 1);
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    moveVendors(ids, handle.dataset.handle);
  };
  const apply = (focus) => {
    app.getState().products = [...el.querySelectorAll('input[value]:checked')].map((i) => i.value);
    app.save();
    render(focus);
    app.defaultsChanged();
  };
  el.onchange = (e) => apply(`input[value="${e.target.value}"]`);
  el.onclick = (e) => {
    const all = e.target.closest('[data-all]');
    if (!all) return;
    toggleAllVersions(all);
    apply(`[data-all="${all.dataset.all}"]`);
  };
  return render;
}

/**
 * @param app {getState, getConfig, save, render, applyTheme, toast, setTmds(on), setSuggest(on), defaultsChanged(), restore(next)}
 * @returns {{open(): void, sync(): void, chooseOs(): void}}
 */
export function setupSettings(app) {
  const dialog = $('#settings-dialog'),
    renderDefaults = osChooser($('#default-products'), app);

  // New workspaces pick their OS versions once, in their own dialog.
  const welcome = $('#welcome-dialog'),
    renderWelcome = osChooser($('#welcome-products'), app);
  $('#welcome-done').onclick = () => welcome.close();
  welcome.addEventListener('close', () => {
    delete app.getState().chooseOs;
    app.save();
  });

  $('#theme').onchange = (e) => {
    app.getState().theme = validTheme(e.target.value);
    app.applyTheme();
    app.save();
  };
  $('#cvss-version').innerHTML = CVSS_VERSIONS.map(
    (v) => `<option value="${v}">CVSS ${v}${v === '3.1' ? ' (default)' : ''}</option>`,
  ).join('');
  $('#cvss-version').onchange = (e) => {
    app.getState().cvss = e.target.value;
    app.save();
    app.render();
  };
  $('#suggest-toggle').onchange = (e) => app.setSuggest(e.target.checked);
  $('#auto-refresh').onchange = (e) => {
    app.getState().auto = e.target.checked;
    app.save();
    app.autoChanged();
  };
  $('#tmds-toggle').onchange = (e) => app.setTmds(e.target.checked);

  const canNotify = () => 'Notification' in window && window.isSecureContext;
  function notificationStatus() {
    const status = $('#notification-status');
    if (!canNotify()) status.textContent = 'Not available in this browser or on this connection.';
    else if (Notification.permission === 'granted')
      status.textContent =
        "On. You get a notification when a case changes while this tab is open. To turn them off, use your browser's site settings.";
    else if (Notification.permission === 'denied')
      status.textContent = 'Blocked. To use them, allow notifications for this site in your browser settings.';
    else status.textContent = '';
    $('#notifications').hidden = !canNotify() || Notification.permission !== 'default';
  }
  async function requestNotifications() {
    const p = await Notification.requestPermission();
    notificationStatus();
    app.toast(
      p === 'granted'
        ? 'Desktop notifications on.'
        : 'Desktop notifications are off. Updated cases are still marked in the sidebar.',
    );
  }
  $('#notifications').onclick = requestNotifications;

  $('#export').onclick = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(app.getState(), null, 2)], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `isitfixed-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  $('#restore').onchange = async (e) => {
    try {
      const f = e.target.files[0];
      if (!f) return;
      if (f.size > 30000000) throw Error('Backup exceeds 30 MB.');
      const report = {},
        next = validateState(JSON.parse(await f.text()), report);
      const notes = [
        report.droppedCases ? `${report.droppedCases} damaged cases will be skipped.` : '',
        report.archivedCases
          ? `${report.archivedCases} cases will be archived: at most ${MAX_OPEN_CASES} can be open.`
          : '',
      ].filter(Boolean);
      if (!confirm([`Replace this workspace with ${next.cases.length} backed-up cases?`, ...notes].join(' '))) return;
      app.restore(next);
      dialog.close();
    } catch (err) {
      app.toast(err.message);
    } finally {
      e.target.value = '';
    }
  };

  // Reflects state and server settings in the controls.
  function sync() {
    const state = app.getState(),
      config = app.getConfig();
    $('#cvss-version').value = state.cvss || '3.1';
    $('#auto-refresh').checked = state.auto;
    $('#theme').value = state.theme;
    $('#tmds-toggle').checked = config.tmds && state.tmds !== false;
    $('#tmds-toggle').disabled = !config.tmds;
    $('#tmds-server-off').hidden = config.tmds;
    $('#suggest-toggle').checked = config.discovery && state.suggest;
    $('#suggest-toggle').disabled = !config.discovery;
    $('#suggest-server-off').hidden = config.discovery;
    notificationStatus();
  }
  return {
    open() {
      renderDefaults();
      sync();
      dialog.showModal();
    },
    sync,
    canNotify,
    requestNotifications,
    chooseOs() {
      renderWelcome();
      welcome.showModal();
      $('#welcome-title').focus();
    },
  };
}
