// Cotta frontend. No framework and no build step: this file is served as-is.
/* global Terminal, FitAddon, WebLinksAddon */

const $app = document.getElementById('app');
const coarse = matchMedia('(pointer: coarse)').matches;

// ---------- tiny DOM helpers ----------

const ICONS = {
  grid: '<rect x="3" y="3" width="5.5" height="5.5" rx="1.5"/><rect x="11.5" y="3" width="5.5" height="5.5" rx="1.5"/><rect x="3" y="11.5" width="5.5" height="5.5" rx="1.5"/><rect x="11.5" y="11.5" width="5.5" height="5.5" rx="1.5"/>',
  lock: '<rect x="4" y="9" width="12" height="8" rx="2"/><path d="M7 9V6.5a3 3 0 016 0V9"/>',
  plus: '<path d="M10 4v12M4 10h12"/>',
  edit: '<path d="M4 16l.8-3.6L13.5 3.7a1.6 1.6 0 012.3 0l.5.5a1.6 1.6 0 010 2.3L7.6 15.2z"/>',
  close: '<path d="M5 5l10 10M15 5L5 15"/>',
  servers: '<rect x="3" y="3.5" width="14" height="5.5" rx="1.8"/><rect x="3" y="11" width="14" height="5.5" rx="1.8"/><path d="M6 6.25h.01M6 13.75h.01"/>',
  moon: '<path d="M16.5 11.8A7 7 0 018.2 3.5a7 7 0 108.3 8.3z"/>',
  sun: '<circle cx="10" cy="10" r="3.2"/><path d="M10 2.5v2M10 15.5v2M2.5 10h2M15.5 10h2M4.7 4.7l1.4 1.4M13.9 13.9l1.4 1.4M4.7 15.3l1.4-1.4M13.9 6.1l1.4-1.4"/>',
  clipboard: '<rect x="4.5" y="4" width="11" height="13" rx="2"/><path d="M7.5 4V3.2A1.2 1.2 0 018.7 2h2.6a1.2 1.2 0 011.2 1.2V4M7.5 9h5M7.5 12.5h3.5"/>',
  key: '<circle cx="7" cy="13" r="3.2"/><path d="M9.3 10.7L16.5 3.5M13.5 6.5l2.2 2.2"/>',
  shield: '<path d="M10 2.5L4 5v4.5c0 4 2.6 6.8 6 8 3.4-1.2 6-4 6-8V5l-6-2.5z"/>',
  left: '<path d="M12 5l-5 5 5 5"/>', right: '<path d="M8 5l5 5-5 5"/>',
  up: '<path d="M5 12l5-5 5 5"/>', down: '<path d="M5 8l5 5 5-5"/>',
  search: '<circle cx="9" cy="9" r="5.5"/><path d="M13.2 13.2L17 17"/>',
};

function icon(name) {
  const s = document.createElement('span');
  s.className = 'icon';
  s.setAttribute('aria-hidden', 'true');
  s.innerHTML = `<svg viewBox="0 0 20 20">${ICONS[name]}</svg>`; // static, trusted markup
  return s;
}

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'required') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) if (c != null && c !== false) el.append(c);
  return el;
}

function toast(msg) {
  const t = h('div', { class: 'toast', role: 'status' }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), 6000);
}

function debounce(fn, ms) {
  let t;
  const later = (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
  later.cancel = () => clearTimeout(t);
  return later;
}

function timeAgo(iso) {
  if (!iso) return 'Never used';
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 90) return 'Used just now';
  if (s < 3600) return `Used ${Math.round(s / 60)} min ago`;
  if (s < 86400) return `Used ${Math.round(s / 3600)} h ago`;
  if (s < 172800) return 'Used yesterday';
  if (s < 30 * 86400) return `Used ${Math.round(s / 86400)} days ago`;
  return 'Used ' + new Date(iso).toLocaleDateString();
}

function runningFor(iso) {
  const m = Math.max(0, Math.round((Date.now() - new Date(iso)) / 60000));
  if (m < 1) return 'under a minute';
  if (m < 60) return `${m} min`;
  if (m < 1440) return `${Math.floor(m / 60)} h ${m % 60} min`;
  const d = Math.floor(m / 1440);
  return d === 1 ? '1 day' : `${d} days`;
}

function initials(name) {
  const parts = name.split(/[^A-Za-z0-9]+/).filter(Boolean);
  const two = parts.length > 1 ? parts[0][0] + parts[1][0] : (parts[0] || '?').slice(0, 2);
  return two.toUpperCase();
}

const addrOf = (x) => `${x.user}@${x.host.includes(':') ? `[${x.host}]` : x.host}${x.port === 22 ? '' : ':' + x.port}`;

// ---------- API ----------

class ApiError extends Error {
  constructor(status, body) {
    super(body.error || 'Something went wrong.');
    this.status = status;
    this.code = body.code;
    this.body = body;
  }
}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: { 'X-Cotta': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, { error: "Can't reach your Cotta server.", code: 'offline' });
  }
  let data = {};
  try { data = await res.json(); } catch { /* empty or non-JSON body */ }
  if (!res.ok) {
    // Vault locked or sign-in expired. Several calls can find out at once;
    // only the first goes to the unlock screen, so it isn't redrawn mid-typing.
    if (res.status === 401 && unlocked) { unlocked = false; boot(); }
    throw new ApiError(res.status, data || {});
  }
  return data;
}

// ---------- app state & routing ----------

const state = { hosts: [], sessions: [], keys: [] };
const createdHere = new Set(); // sessions started in this tab
let view = null;               // { destroy() } of the mounted view
let unlocked = false;

function mount(node, v) {
  if (view && view.destroy) view.destroy();
  view = v || null;
  $app.replaceChildren(node);
}

async function boot() {
  let st;
  try {
    st = await api('GET', '/api/state');
  } catch (e) {
    mount(h('div', { class: 'gate' }, h('form', {}, brand(), h('p', { class: 'error' }, e.message),
      h('button', { class: 'btn primary', type: 'button', onclick: boot }, 'Try again'))));
    return;
  }
  unlocked = st.unlocked;
  if (!st.initialized) return gate('setup');
  if (!st.unlocked) return gate('unlock');
  route();
}

function route() {
  if (!unlocked) return;
  const hash = location.hash || '#/';
  const m = hash.match(/^#\/s\/([0-9a-f]+)(\/files)?$/);
  if (m) {
    const mode = m[2] ? 'files' : 'terminal';
    // Switching between Terminal and Files keeps the same view alive.
    if (view && view.sessionId === m[1]) return view.setMode(mode);
    return sessionView(m[1], mode);
  }
  if (hash === '#/keys') return keysView();
  if (hash === '#/vault') return vaultView();
  return homeView();
}
window.addEventListener('hashchange', route);

const brand = () => h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), 'Cotta');

// ---------- setup / unlock ----------

function gate(mode) {
  const setup = mode === 'setup';
  const code = setup ? h('input', {
    class: 'input mono',
    type: 'text',
    name: 'setup-code',
    required: true,
    autocomplete: 'off',
    autocapitalize: 'off',
    autocorrect: 'off',
    spellcheck: 'false',
    inputmode: 'text',
    placeholder: 'XXXX-XXXX-XXXX-XXXX',
    'data-1p-ignore': 'true',
    'data-lpignore': 'true',
    'data-bwignore': 'true',
    'data-form-type': 'other',
  }) : null;
  const pass = h('input', { class: 'input', type: 'password', required: true, autocomplete: setup ? 'new-password' : 'current-password', minlength: setup ? 8 : null });
  const again = setup ? h('input', { class: 'input', type: 'password', required: true, autocomplete: 'new-password' }) : null;
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, setup ? 'Create vault' : 'Unlock');
  const form = h('form', {
    onsubmit: async (ev) => {
      ev.preventDefault();
      err.textContent = '';
      if (setup && pass.value !== again.value) { err.textContent = "Those two don't match."; return; }
      btn.disabled = true;
      try {
        await api('POST', setup ? '/api/setup' : '/api/unlock', setup ? { code: code.value, passphrase: pass.value } : { passphrase: pass.value });
        unlocked = true;
        route();
      } catch (e) {
        err.textContent = e.message;
        btn.disabled = false;
        if (setup && e.code === 'wrong_setup_code') code.select();
        else if (!setup || e.code === 'weak_passphrase') pass.select();
      }
    },
  },
    brand(),
    h('h1', {}, setup ? 'Choose a master passphrase' : 'Unlock Cotta'),
    h('p', { class: 'muted' }, setup
      ? 'It encrypts your saved keys and passwords. There is no way to recover it if you forget it.'
      : 'Enter your master passphrase to continue.'),
    setup && h('label', { class: 'field' },
      h('span', {}, 'Setup code'),
      code,
      h('small', { class: 'field-hint' }, 'Shown at the end of install, in ', h('code', {}, 'docker logs Cotta'), ', or in the terminal when running from source.')),
    h('label', { class: 'field' }, h('span', {}, 'Master passphrase'), pass),
    setup && h('label', { class: 'field' }, h('span', {}, 'Type it again'), again),
    err, btn);
  mount(h('div', { class: 'gate' }, form));
  (code || pass).focus();
}

async function lockVault() {
  unlocked = false; // boot() sets it again if locking didn't work
  try { await api('POST', '/api/lock'); } catch { /* boot() shows the gate either way */ }
  boot();
}

// The server locks after a while without real use, and only these reports
// count as use: its own polling and terminal output don't. Listening on the
// window in the capture phase also catches events in the terminal and dialogs.
const ACTIVE_EVERY = 20000; // well under the shortest idle lock, 1 minute
let activeAt = 0;
function noteActivity(ev) {
  if (!ev.isTrusted || !unlocked) return;
  const now = Date.now();
  if (now >= activeAt && now - activeAt < ACTIVE_EVERY) return;
  activeAt = now;
  api('POST', '/api/active').catch(() => { /* a 401 is handled by api(); otherwise the next use tries again */ });
}
// input covers dictation and on-screen keyboards that send no key events.
for (const type of ['keydown', 'input', 'pointerdown', 'wheel', 'touchstart', 'touchmove', 'drop']) {
  window.addEventListener(type, noteActivity, { capture: true, passive: true });
}

// ---------- dialogs ----------

// modal shows a dialog and resolves with the chosen action's value, or null
// when dismissed.
function modal({ title, body, actions }) {
  return new Promise((resolve) => {
    let result = null;
    const dlg = h('dialog', { onclose: () => { dlg.remove(); resolve(result); } },
      h('form', { method: 'dialog', onsubmit: (ev) => { ev.preventDefault(); const p = actions.find((a) => a.primary); result = p ? resolveValue(p) : null; dlg.close(); } },
        h('h2', {}, title), body,
        h('div', { class: 'dialog-actions' }, actions.map((a) =>
          h('button', { class: 'btn ' + (a.class || (a.primary ? 'primary' : 'quiet')), type: a.primary ? 'submit' : 'button', onclick: a.primary ? null : () => { result = resolveValue(a); dlg.close(); } }, a.label)))));
    const resolveValue = (a) => (typeof a.value === 'function' ? a.value() : a.value);
    document.body.append(dlg);
    dlg.showModal();
  });
}

function askPassword(host, message) {
  const input = h('input', { class: 'input', type: 'password', required: true, autocomplete: 'off' });
  setTimeout(() => input.focus());
  return modal({
    title: `Password for ${host.name}`,
    body: [h('p', { class: 'muted' }, message), h('label', { class: 'field' }, h('span', {}, host.addr), input)],
    actions: [{ label: 'Cancel', value: null }, { label: 'Connect', primary: true, value: () => input.value }],
  });
}

function confirmHostKey(host, info) {
  if (info.code === 'hostkey_changed') {
    return modal({
      title: `${host.name} has a different key`,
      body: [
        h('div', { class: 'check warn' },
          h('strong', {}, 'This is not the server key you trusted.'),
          h('span', {}, 'Either the server was reinstalled, or something is impersonating it. If you did not expect this, do not connect.'),
          info.via && h('span', {}, `Cotta reaches it through ${info.via}, where the same address can also belong to another machine.`),
          h('span', {}, 'Trusted before:'), h('span', { class: 'mono' }, info.pinnedFingerprint),
          h('span', {}, 'Offered now:'), h('span', { class: 'mono' }, `${info.keyType} ${info.fingerprint}`)),
      ],
      actions: [{ label: 'Trust the new key', value: true, class: 'danger' }, { label: "Don't connect", primary: true, value: false }],
    });
  }
  return modal({
    title: `First time connecting to ${host.name}`,
    body: [
      h('div', { class: 'check ok' },
        h('strong', {}, 'Check this fingerprint matches the server'),
        h('span', { class: 'mono' }, `${info.keyType} ${info.fingerprint}`),
        h('span', {}, 'Cotta will remember it and warn you if it ever changes.')),
    ],
    actions: [{ label: 'Cancel', value: false }, { label: 'Trust & connect', primary: true, value: true }],
  });
}

// answerServer shows what a server asks at sign-in, such as a one-time code,
// in one dialog until the sign-in is over. It resolves with the new session,
// or null when cancelled, and rejects like api(). All text in a step comes
// from the server: it is only ever added as text.
const SIGNIN_PEEK = 3000;
const SIGNIN_RETRY = 1500;
const asksForCode = (prompt) => /code|token|\botp\b|\bpin\b|one[- ]?time|verif|authenticat|2fa/i.test(prompt);

function answerServer(first) {
  const path = '/api/signins/' + first.signin;
  return new Promise((resolve, reject) => {
    let over = false, step = 0, waiting = false, timer = 0;
    const form = h('form', { method: 'dialog' });
    const dlg = h('dialog', { class: 'signin', 'aria-labelledby': 'signin-title', onclose: () => { if (!over) cancel(); } }, form);

    function finish(settle, value) {
      over = true;
      clearTimeout(timer);
      if (dlg.open) dlg.close();
      dlg.remove();
      settle(value);
    }
    function cancel() {
      if (over) return;
      api('DELETE', path).catch(() => { /* it has ended, or ends by itself soon */ });
      finish(resolve, null);
    }

    // send gives the answers to the current step, or without any only waits
    // for news. A phone may drop the request while its owner is in another
    // app, so it is repeated; the server ignores answers it already has.
    async function send(answers) {
      const at = step;
      while (!over) {
        try {
          const r = await api('POST', path, { step: at, answers });
          if (over) {
            // Cancelled just as it succeeded.
            if (r.id) api('DELETE', '/api/sessions/' + r.id).catch(() => {});
          } else if (r.signin) show(r);
          else finish(resolve, r);
          return;
        } catch (e) {
          if (over) return;
          if (e.code !== 'offline') { finish(reject, e); return; }
          await new Promise((next) => setTimeout(next, SIGNIN_RETRY));
        }
      }
    }

    // peek notices when the question no longer stands: time ran out, the
    // server hung up, or the vault was locked.
    async function peek() {
      const at = step;
      let stale = false;
      try {
        const r = await api('GET', path);
        stale = r.done || r.step !== at;
      } catch (e) { stale = e.code !== 'offline'; }
      if (over || waiting || step !== at) return;
      if (stale) { waiting = true; send(); } else timer = setTimeout(peek, SIGNIN_PEEK);
    }

    function show(r) {
      const asks = r.questions.length > 0;
      if (!asks && waiting && r.step === step && !r.instruction) { send(); return; }
      clearTimeout(timer);
      step = r.step;
      waiting = !asks;
      const said = (title, text, id) => (title || text) && h('div', { class: 'check', id },
        h('span', {}, 'Message from the server'),
        title && h('strong', {}, title),
        text && h('p', { class: 'signin-text' }, text));
      const waitText = r.title || r.instruction ? 'Waiting for the server…'
        : 'Waiting for the server. If it sent a request to your phone, approve it there.';
      const fields = r.questions.map((q, i) => h('input', {
        class: 'input', type: q.echo ? 'text' : 'password',
        'aria-describedby': q.message ? `signin-message-${i}` : null,
        autocomplete: asksForCode(q.prompt) ? 'one-time-code' : 'off',
        autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false',
      }));
      const status = h('p', { class: 'muted', role: 'status' }, asks ? 'Your answer goes straight to the server. Cotta doesn\'t save it.' : waitText);
      const submit = asks && h('button', { class: 'btn primary', type: 'submit' }, 'Continue');
      form.onsubmit = (ev) => {
        ev.preventDefault();
        if (waiting) return;
        waiting = true;
        clearTimeout(timer);
        const answers = fields.map((f) => f.value);
        for (const f of fields) f.disabled = true;
        submit.disabled = true;
        status.textContent = 'Waiting for the server…';
        send(answers);
      };
      form.replaceChildren(...[
        h('h2', { id: 'signin-title' }, `Sign in to ${r.server.name}`),
        h('p', { class: 'mono muted signin-addr' }, r.server.addr),
        r.again && h('p', { class: 'error', role: 'alert' }, 'The server didn\'t accept that and is asking again.'),
        said(r.title, r.instruction),
        ...fields.flatMap((f, i) => [
          said('', r.questions[i].message, `signin-message-${i}`),
          h('label', { class: 'field' }, h('span', {}, r.questions[i].prompt || 'Answer'), f),
        ]),
        status,
        h('div', { class: 'dialog-actions' }, h('button', { class: 'btn quiet', type: 'button', onclick: cancel }, 'Cancel'), submit),
      ].filter(Boolean));
      if (!dlg.open) { document.body.append(dlg); dlg.showModal(); }
      if (asks) {
        fields[0].focus();
        timer = setTimeout(peek, SIGNIN_PEEK);
      } else {
        send();
      }
    }
    show(first);
  });
}

// ---------- connecting ----------

function estimateSize() {
  return { cols: Math.max(20, Math.floor((innerWidth - 60) / 8.4)), rows: Math.max(8, Math.floor((innerHeight - 190) / 18)) };
}

// connect starts a session and opens it on the terminal, or on Files when
// files is true.
//
// A server may be reached through others, and each of them can have a question
// of its own: e.body.server says which one it is about. passwords holds the
// typed ones by server id.
async function connect(host, files = false, passwords = {}) {
  try {
    let s = await api('POST', '/api/sessions', { hostId: host.id, passwords, ...estimateSize() });
    if (s.signin) s = await answerServer(s);
    if (!s) return; // cancelled
    createdHere.add(s.id);
    location.hash = '#/s/' + s.id + (files ? '/files' : '');
  } catch (e) {
    const at = e.body?.server || host;
    if (e.code === 'password_required' || (e.code === 'auth_failed' && passwords[at.id])) {
      const pw = await askPassword(at, e.message);
      if (pw) return connect(host, files, { ...passwords, [at.id]: pw });
    } else if (e.code === 'hostkey_unknown' || e.code === 'hostkey_changed') {
      if (await confirmHostKey(at, e.body)) {
        try {
          await api('POST', `/api/hosts/${at.id}/trust`, { hostKey: e.body.hostKey });
        } catch (e2) { toast(e2.message); return; }
        return connect(host, files, passwords);
      }
    } else if (e.status !== 401) {
      toast(`${at.name}: ${e.message}`);
    }
  }
}

async function withBusy(btn, label, fn) {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  try { await fn(); } finally { btn.disabled = false; btn.textContent = old; }
}

// ---------- light / dark ----------
// With no saved choice the system setting decides; the switch saves an
// explicit choice in this browser (theme.js applies it before first paint).

const systemDark = matchMedia('(prefers-color-scheme: dark)');
function isDark() {
  const chosen = document.documentElement.dataset.theme;
  return chosen ? chosen === 'dark' : systemDark.matches;
}
function syncThemeColor() {
  document.querySelector('meta[name=theme-color]')?.setAttribute('content', isDark() ? '#1D1512' : '#EDE4DA');
}
systemDark.addEventListener('change', syncThemeColor);
syncThemeColor();

// themeButton offers the theme you are not in. compact = icon only.
function themeButton(compact) {
  const btn = h('button', { class: 'btn ghost theme-switch' + (compact ? ' icon-only' : ''), type: 'button' });
  const paint = () => {
    const label = isDark() ? 'Light mode' : 'Dark mode';
    btn.replaceChildren(icon(isDark() ? 'sun' : 'moon'), compact ? '' : label);
    btn.setAttribute('aria-label', label);
  };
  btn.addEventListener('click', () => {
    const next = isDark() ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('cotta-theme', next); } catch { /* still applies for this visit */ }
    syncThemeColor();
    document.querySelectorAll('.theme-switch').forEach((b) => b.dispatchEvent(new Event('repaint')));
  });
  btn.addEventListener('repaint', paint);
  systemDark.addEventListener('change', paint);
  paint();
  return btn;
}

// ---------- shell chrome (sidebar / mobile bars) ----------

function shell(active, main) {
  const link = (href, label, key, extra) => h('a', { href, 'aria-current': active === key ? 'page' : null }, label, extra);
  return h('div', { class: 'shell' },
    h('nav', { class: 'sidebar', 'aria-label': 'Main' },
      brand(),
      h('div', { class: 'nav' },
        link('#/', 'All servers', 'home', h('span', { class: 'count' }, String(state.hosts.length || ''))),
        link('#/keys', 'Keys', 'keys'),
        link('#/vault', 'Vault & backup', 'vault')),
      h('div', { class: 'spacer' }),
      h('div', { class: 'nav' },
        themeButton(false),
        h('button', { class: 'btn ghost', type: 'button', onclick: lockVault }, icon('lock'), 'Lock vault'))),
    h('header', { class: 'topbar' },
      brand(),
      h('div', { class: 'actions' },
        h('a', { class: 'btn ghost icon-only', href: '#/vault', 'aria-label': 'Vault & backup', 'aria-current': active === 'vault' ? 'page' : null }, icon('shield')),
        themeButton(true),
        h('button', { class: 'btn ghost icon-only', type: 'button', 'aria-label': 'Lock vault', onclick: lockVault }, icon('lock')))),
    main,
    h('nav', { class: 'tabbar', 'aria-label': 'Main' },
      h('a', { href: '#/', 'aria-current': active === 'home' ? 'page' : null }, icon('servers'), 'Servers'),
      h('a', { href: '#/keys', 'aria-current': active === 'keys' ? 'page' : null }, icon('key'), 'Keys')));
}

// ---------- groups and search ----------
// A server is in one group or none. A group exists only as long as a server
// names it, so the list of groups is always worked out from the servers.

const groupKey = (name) => (name || '').toLowerCase();

// groupsOf returns [{ key, name, hosts }] in name order, with the servers in no
// group (key '') last. Servers keep the order the server sent them in.
function groupsOf(hosts) {
  const byKey = new Map();
  for (const x of hosts) {
    const key = groupKey(x.group);
    if (!byKey.has(key)) byKey.set(key, { key, name: x.group || '', hosts: [] });
    byKey.get(key).hosts.push(x);
  }
  return [...byKey.values()].sort((a, b) =>
    (!a.key - !b.key) || a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true }));
}

const searchTerms = (q) => q.toLowerCase().split(/\s+/).filter(Boolean);

// Every word typed has to appear in the name, address, user name or group.
function matches(x, terms) {
  const text = [x.name, addrOf(x), x.host, x.user, x.group || ''].join('\n').toLowerCase();
  return terms.every((t) => text.includes(t));
}

// marked returns text with the parts that match the search wrapped in <mark>.
function marked(text, terms) {
  const low = text.toLowerCase();
  // Lower-casing a few letters changes the length, which would shift the marks.
  if (!terms.length || low.length !== text.length) return text;
  const hit = new Array(text.length).fill(false);
  for (const t of terms) {
    for (let i = low.indexOf(t); i !== -1; i = low.indexOf(t, i + 1)) hit.fill(true, i, i + t.length);
  }
  const out = [];
  for (let i = 0, j = 1; j <= text.length; j++) {
    if (j < text.length && hit[j] === hit[i]) continue;
    out.push(hit[i] ? h('mark', {}, text.slice(i, j)) : text.slice(i, j));
    i = j;
  }
  return out;
}

// Which groups are folded is remembered in this browser.
const folded = new Set((() => {
  try { return [].concat(JSON.parse(localStorage.getItem('cotta-folded')) || []); } catch { return []; }
})());
function setFolded(key, on) {
  if (on) folded.add(key); else folded.delete(key);
  try { localStorage.setItem('cotta-folded', JSON.stringify([...folded])); } catch { /* still applies for this visit */ }
}

// ---------- home ----------

async function homeView() {
  const quickInput = h('input', { id: 'qc', type: 'text', placeholder: coarse ? 'Paste user@host or an IP' : 'Paste anything — user@host, an ssh command, or just an IP', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
  const quickErr = h('p', { class: 'error', role: 'alert' });
  const runningBox = h('div');

  // The head of "All servers" is built once and only the list under it is
  // repainted, so a refresh never touches what is being typed.
  const search = h('input', {
    id: 'find', type: 'search', placeholder: coarse || matchMedia('(max-width: 760px)').matches ? 'Search your servers' : 'Search name, address, user or group',
    autocomplete: 'off', autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false', enterkeyhint: 'go',
    'aria-describedby': 'find-status', 'aria-controls': 'server-list',
    oninput: () => onSearch(),
    onkeydown: (ev) => {
      if (ev.key === 'Escape' && search.value) { ev.preventDefault(); clearSearch(); }
      if (ev.key === 'Enter' && !ev.isComposing) { ev.preventDefault(); openOnly(); }
    },
  });
  const clearBtn = h('button', { class: 'find-clear', type: 'button', 'aria-label': 'Clear search', onclick: () => clearSearch() }, icon('close'));
  const finder = h('div', { class: 'find', role: 'search' },
    h('label', { class: 'sr', for: 'find' }, 'Search servers'), icon('search'), search,
    h('kbd', { 'aria-hidden': 'true', title: 'Press / to search' }, '/'), clearBtn);
  const total = h('span', { class: 'total' });
  const status = h('p', { class: 'find-status', id: 'find-status', role: 'status' });
  const list = h('div', { class: 'server-list', id: 'server-list' });
  const hostsBox = h('section', { class: 'section servers', 'aria-labelledby': 'servers-title' },
    h('div', { class: 'section-head servers-head' },
      h('div', { class: 'servers-title' }, h('h2', { id: 'servers-title' }, 'All servers'), total),
      finder,
      h('button', { class: 'btn quiet import-open', type: 'button', 'aria-label': 'Import from SSH config', onclick: () => importConfig() },
        h('span', { class: 'long' }, 'Import from SSH config'), h('span', { class: 'short' }, 'Import')),
      h('button', { class: 'btn outline', type: 'button', onclick: () => openHostDialog({ onSaved: saved }) }, icon('plus'), 'Add server')),
    status, list);

  const importConfig = () => openImportDialog({
    onImported: async (added) => {
      await saved(added[0]); // they share a group, which is unfolded
      toast(added.length === 1 ? 'Added 1 server.' : `Added ${added.length} servers.`);
    },
  });

  const quick = h('form', {
    class: 'quick',
    onsubmit: async (ev) => {
      ev.preventDefault();
      quickErr.textContent = '';
      const text = quickInput.value.trim();
      if (!text) return openHostDialog({ onSaved: saved });
      try {
        const p = await api('POST', '/api/parse', { text });
        const match = state.hosts.find((x) => x.host.toLowerCase() === p.host.toLowerCase() && x.port === p.port && (!p.user || x.user === p.user));
        if (match) { quickInput.value = ''; return connect(match); }
        openHostDialog({ prefill: p, pasted: text, onSaved: saved });
      } catch (e) { quickErr.textContent = e.message; }
    },
  }, h('label', { class: 'sr', for: 'qc' }, 'Quick connect'), quickInput, h('button', { class: 'btn primary', type: 'submit' }, 'Connect'));

  const main = h('main', { class: 'main' },
    h('section', { class: 'section' }, h('h1', { class: 'title' }, 'Where to?'), quick, quickErr),
    runningBox, hostsBox);

  const liveSessions = () => new Map(state.sessions.map((s) => [s.hostId, s]));

  function card(x, s, terms) {
    const nameId = `host-${x.id}-name`;
    const via = x.jumpHostId && state.hosts.find((y) => y.id === x.jumpHostId)?.name;
    // data-focus finds the same control again after a repaint.
    const btn = (role, attrs, ...children) => h(attrs.href ? 'a' : 'button',
      { type: attrs.href ? null : 'button', 'data-focus': `host-${x.id}-${role}`, 'aria-describedby': nameId, ...attrs }, ...children);
    return h('article', { class: 'card', 'aria-labelledby': nameId },
      h('div', { class: 'card-head' },
        h('div', { class: 'tile', 'aria-hidden': 'true' }, initials(x.name)),
        h('div', { class: 'card-text' },
          h('strong', { id: nameId, title: x.name }, marked(x.name, terms)),
          h('span', { class: 'mono', title: addrOf(x) }, marked(addrOf(x), terms)),
          via && h('span', { title: `via ${via}` }, `via ${via}`))),
      h('div', { class: 'card-meta' + (s ? ' running' : '') }, s ? 'Session running' : timeAgo(x.lastUsedAt)),
      h('div', { class: 'card-actions' },
        s
          ? btn('go', { class: 'btn primary', href: '#/s/' + s.id }, 'Resume')
          : btn('go', { class: 'btn primary', onclick: (ev) => withBusy(ev.currentTarget, 'Connecting…', () => connect(x)) }, 'Connect'),
        s
          ? btn('files', { class: 'btn', href: '#/s/' + s.id + '/files' }, 'Files')
          : btn('files', { class: 'btn', onclick: (ev) => withBusy(ev.currentTarget, 'Opening…', () => connect(x, true)) }, 'Files'),
        h('button', { class: 'btn icon-only', type: 'button', 'data-focus': `host-${x.id}-edit`, 'aria-label': `Edit ${x.name}`, onclick: () => openHostDialog({ host: x, onSaved: saved }) }, icon('edit'))));
  }

  function groupSection(g, i, live, terms) {
    const title = g.key ? g.name : 'No group';
    const searching = terms.length > 0;
    // A search shows what it found, folded or not.
    const open = searching || !folded.has(g.key);
    const running = g.hosts.filter((x) => live.has(x.id)).length;
    const label = [
      !searching && icon(open ? 'down' : 'right'),
      h('span', { class: 'group-name', title }, marked(title, g.key ? terms : [])),
      h('span', { class: 'group-count' }, String(g.hosts.length), h('span', { class: 'sr' }, g.hosts.length === 1 ? ' server' : ' servers')),
      running > 0 && h('span', { class: 'pill' }, `${running} running`),
      !open && h('span', { class: 'group-peek', 'aria-hidden': 'true' }, g.hosts.map((x) => x.name).join(' · ')),
    ];
    const bodyId = `group-${i}`;
    return h('section', { class: 'group' + (open ? '' : ' folded'), 'aria-label': title },
      h('h3', {}, searching
        ? h('span', { class: 'group-toggle' }, label)
        : h('button', {
          class: 'group-toggle', type: 'button', 'aria-expanded': String(open), 'aria-controls': bodyId, 'data-focus': 'group-' + g.key,
          onclick: () => { setFolded(g.key, open); paintList(); },
        }, label)),
      h('div', { class: 'grid', id: bodyId, hidden: !open }, open && g.hosts.map((x) => card(x, live.get(x.id), terms))));
  }

  const found = () => {
    const terms = searchTerms(search.value);
    return { terms, hosts: state.hosts.filter((x) => matches(x, terms)) };
  };

  // keepFocus runs a repaint and puts the cursor back on the same control.
  function keepFocus(fn) {
    const key = document.activeElement?.dataset?.focus;
    fn();
    if (key) main.querySelector(`[data-focus="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
  }

  function paintList() {
    keepFocus(() => {
      const live = liveSessions();
      const { terms, hosts } = found();
      const searching = terms.length > 0;
      const grouped = state.hosts.some((x) => x.group);
      const n = state.hosts.length;
      total.textContent = n > 1 ? String(n) : '';
      finder.hidden = n < 2 && !search.value;
      finder.classList.toggle('active', !!search.value);
      let says = '';
      if (searching && hosts.length) {
        says = `${hosts.length} of ${n} servers`;
        if (hosts.length === 1) says += ` · Press Enter to ${live.has(hosts[0].id) ? 'resume' : 'connect to'} ${hosts[0].name}`;
      } else if (searching) says = 'No servers found';
      if (status.textContent !== says) status.textContent = says;
      status.classList.toggle('sr', !says || !hosts.length);

      let body;
      if (!n) {
        body = h('div', { class: 'empty' }, h('strong', {}, 'No servers yet'),
          h('span', {}, 'Paste an address or an ssh command above and Cotta will fill in the rest.'),
          h('button', { class: 'btn outline', type: 'button', 'data-focus': 'import-empty', onclick: () => importConfig() }, 'Import from SSH config'));
      } else if (!hosts.length) {
        body = h('div', { class: 'empty' }, h('strong', {}, `Nothing matches “${search.value.trim()}”`),
          h('span', {}, 'Search looks at names, addresses, user names and groups. To connect somewhere new, use quick connect at the top.'),
          h('button', { class: 'btn outline', type: 'button', onclick: () => clearSearch() }, 'Clear search'));
      } else if (grouped) {
        body = groupsOf(hosts).map((g, i) => groupSection(g, i, live, terms));
      } else {
        body = h('div', { class: 'grid' }, hosts.map((x) => card(x, live.get(x.id), terms)));
      }
      list.replaceChildren(...[].concat(body));
    });
  }

  function onSearch() {
    // Scrolled far down the list: bring the results up under the search field.
    const scrolledPast = hostsBox.getBoundingClientRect().top < 0;
    hostsBox.classList.toggle('pinned', !!search.value && (scrolledPast || hostsBox.classList.contains('pinned')));
    paintList();
    if (scrolledPast) hostsBox.scrollIntoView();
  }

  function clearSearch() {
    search.value = '';
    onSearch();
    search.focus();
  }

  let opening = false;
  async function openOnly() {
    const { terms, hosts } = found();
    if (!terms.length || hosts.length !== 1 || opening) return;
    const s = liveSessions().get(hosts[0].id);
    if (s) { location.hash = '#/s/' + s.id; return; }
    opening = true;
    status.textContent = `Connecting to ${hosts[0].name}…`;
    try { await connect(hosts[0]); } finally { opening = false; if (alive) paintList(); }
  }

  // "/" jumps to the search field from anywhere on the page.
  const slash = (ev) => {
    if (ev.key !== '/' || ev.ctrlKey || ev.metaKey || ev.altKey || finder.hidden) return;
    if (ev.target.closest('input, textarea, select, dialog')) return;
    ev.preventDefault();
    search.focus();
  };
  window.addEventListener('keydown', slash);

  // A server just added or edited is not left hidden in a folded group.
  async function saved(x) {
    if (x) setFolded(groupKey(x.group), false);
    await load();
    paintList();
  }

  function paint() {
    keepFocus(() => { paintRunning(); paintList(); });
    const count = document.querySelector('.sidebar .count');
    if (count) count.textContent = String(state.hosts.length || '');
  }

  function paintRunning() {
    runningBox.replaceChildren(...(state.sessions.length ? [h('section', { class: 'section', 'aria-label': 'Still running' },
      h('div', { class: 'section-head' }, h('h2', {}, 'Still running'),
        h('span', { class: 'sub' }, `${state.sessions.length} ${state.sessions.length === 1 ? 'session' : 'sessions'} kept alive on your Cotta server`)),
      h('div', { class: 'grid running' }, state.sessions.map((s) =>
        h('article', { class: 'card live' },
          h('div', { class: 'card-head' },
            h('div', { class: 'tile' }, initials(s.name)),
            h('div', { class: 'card-text' }, h('strong', {}, s.name),
              h('span', {}, `${s.attached ? 'Open' : 'Left open'} on ${s.lastDevice} · running ${runningFor(s.startedAt)}`)),
            h('a', { class: 'btn primary', href: '#/s/' + s.id, 'data-focus': `run-${s.id}-resume` }, 'Resume'),
            h('button', { class: 'btn', type: 'button', 'data-focus': `run-${s.id}-end`, onclick: () => endSession(s).then(load) }, 'End')),
          h('div', { class: 'lastline' }, s.lastLine || ' ')))))] : []));
  }

  let alive = true, painted = '';
  async function load() {
    try {
      const [hosts, sessions] = await Promise.all([api('GET', '/api/hosts'), api('GET', '/api/sessions')]);
      if (!alive) return;
      state.hosts = hosts;
      state.sessions = sessions;
      // Repaint only when something changed (or a minute ticked over), so a
      // button is never swapped out from under a click.
      const snapshot = JSON.stringify([hosts, sessions, Math.floor(Date.now() / 60000)]);
      if (snapshot !== painted) { painted = snapshot; paint(); }
    } catch { /* 401 is handled by api(); other errors retry on the next tick */ }
  }
  const timer = setInterval(load, 5000);
  mount(shell('home', main), { destroy() { alive = false; clearInterval(timer); window.removeEventListener('keydown', slash); } });
  paint();
  await load();
  // Unless the person has started on something else meanwhile.
  if (!coarse && alive && document.activeElement === document.body) quickInput.focus();
}

async function endSession(s) {
  const ok = await modal({
    title: `End the session on ${s.name}?`,
    body: h('p', { class: 'muted' }, 'The shell is closed on the server and anything running in it stops.'),
    actions: [{ label: 'Keep it running', value: false }, { label: 'End session', primary: true, value: true }],
  });
  if (!ok) return false;
  try { await api('DELETE', '/api/sessions/' + s.id); } catch (e) { toast(e.message); }
  return true;
}

// ---------- add / edit a server ----------

// groupField is the group box with the existing groups under it. hostId is the
// server being edited, if any.
function groupField(value, hostId) {
  const names = groupsOf(state.hosts).filter((g) => g.key).map((g) => g.name);
  const input = h('input', { id: 'host-group', class: 'input', type: 'text', value, maxlength: 60, placeholder: 'None', autocomplete: 'off', spellcheck: 'false', 'aria-describedby': 'host-group-hint', oninput: () => paint() });
  // Existing groups, one press each. Pressing the chosen one takes it off.
  const chips = names.map((n) => h('button', {
    class: 'chip', type: 'button',
    onclick: () => { input.value = groupKey(input.value.trim()) === groupKey(n) ? '' : n; paint(); },
  }, n));
  const paint = () => chips.forEach((c, i) => c.setAttribute('aria-pressed', String(groupKey(input.value.trim()) === groupKey(names[i]))));
  paint();
  return {
    el: h('div', { class: 'field' },
      h('span', {}, h('label', { for: 'host-group' }, 'Group'), ' (optional)'),
      input,
      chips.length > 0 && h('div', { class: 'chips', role: 'group', 'aria-label': 'Existing groups' }, chips),
      h('small', { class: 'field-hint', id: 'host-group-hint' }, chips.length ? 'Pick one, or type a new name. Leave empty for no group.' : 'Type a name to start a group, such as Home or Work.')),
    // Typing an existing group in other capitals joins it rather than starting a
    // twin, unless this server is the only one in it and is renaming it.
    chosen() {
      const typed = input.value.trim().replace(/\s+/g, ' ');
      return state.hosts.find((x) => x.id !== hostId && groupKey(x.group) === groupKey(typed))?.group ?? typed;
    },
  };
}

async function openHostDialog({ host = null, prefill = null, pasted = '', onSaved = () => {} } = {}) {
  try { state.keys = await api('GET', '/api/keys'); } catch { return; }
  const isNew = !host;
  const v = host || {
    name: prefill?.name || '', user: prefill?.user || '', host: prefill?.host || '', port: prefill?.port || 22,
    authType: state.keys.length ? 'key' : 'password', keyId: state.keys[0]?.id ?? null,
  };
  let nameTouched = !isNew;
  let probe = null; // last probe result for the host/port currently typed

  const paste = h('input', { class: 'input mono', type: 'text', value: pasted, placeholder: 'ssh deploy@example.com -p 2222', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
  const pasteNote = h('p', { class: 'error' });
  const user = h('input', { class: 'input mono', type: 'text', value: v.user, required: true, autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
  const hostIn = h('input', { class: 'input mono', type: 'text', value: v.host, required: true, autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
  const port = h('input', { class: 'input mono', type: 'text', inputmode: 'numeric', value: String(v.port), required: true });
  const name = h('input', { class: 'input', type: 'text', value: v.name, placeholder: 'Shown on the card', oninput: () => { nameTouched = true; } });
  const radio = (val) => h('input', { type: 'radio', name: 'auth', value: val, checked: v.authType === val, onchange: syncAuth });
  const keySel = h('select', { class: 'input' }, state.keys.map((k) => h('option', { value: String(k.id) }, k.name)));
  if (v.keyId != null) keySel.value = String(v.keyId);
  const password = h('input', { class: 'input', type: 'password', autocomplete: 'off', placeholder: host?.hasPassword ? 'Leave empty to keep the stored one' : 'Stored encrypted' });
  const rKey = radio('key'), rPw = radio('password'), rAsk = radio('ask');
  if (!state.keys.length) rKey.disabled = true;
  const check = h('div', { class: 'check' }, 'Enter a host and Cotta will check it.');
  const err = h('p', { class: 'error', role: 'alert' });
  const saveBtn = h('button', { class: 'btn quiet', type: 'button', onclick: () => submit(false) }, 'Save');
  const goBtn = h('button', { class: 'btn primary', type: 'submit' }, 'Save & connect');

  // The server to go through, offered once there is another one.
  const others = state.hosts.filter((x) => x.id !== host?.id)
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true }));
  const jump = h('select', { class: 'input', onchange: () => { paintCheck(); runProbe(); } },
    h('option', { value: '' }, 'Nothing, connect directly'),
    others.map((x) => h('option', { value: String(x.id) }, `${x.name} (${addrOf(x)})`)));
  jump.value = v.jumpHostId ? String(v.jumpHostId) : '';
  const jumpHost = () => others.find((x) => String(x.id) === jump.value);

  const group = groupField(v.group || '', host?.id);

  function syncAuth() {
    keySel.style.display = rKey.checked ? '' : 'none';
    password.style.display = rPw.checked ? '' : 'none';
  }

  const applyParsed = debounce(async () => {
    pasteNote.textContent = '';
    if (!paste.value.trim()) return;
    try {
      const p = await api('POST', '/api/parse', { text: paste.value });
      if (p.user) user.value = p.user;
      hostIn.value = p.host;
      port.value = String(p.port);
      if (!nameTouched) name.value = p.name;
      pasteNote.textContent = (p.warnings || []).join(' ');
      runProbe();
    } catch (e) { pasteNote.textContent = e.message; }
  }, 250);
  paste.addEventListener('input', applyParsed);

  let probeSeq = 0;
  const runProbe = debounce(async () => {
    const hv = hostIn.value.trim(), pv = Number(port.value);
    const seq = ++probeSeq;
    probe = null;
    paintCheck();
    if (!hv || !pv || jumpHost()) return;
    check.className = 'check';
    check.replaceChildren('Checking from your Cotta server…');
    try {
      const res = await api('POST', '/api/probe', { host: hv, port: pv });
      if (seq !== probeSeq) return;
      probe = { ...res, host: hv, port: pv };
    } catch (e) {
      if (seq !== probeSeq) return;
      probe = { reachable: false, error: e.message };
    }
    paintCheck();
  }, 500);
  hostIn.addEventListener('input', runProbe);
  port.addEventListener('input', runProbe);

  // What the probe means for trust: 'new' key to pin, 'same' as pinned, or 'changed'.
  function trustState() {
    if (!probe?.reachable || jumpHost()) return null;
    const sameTarget = host && host.host === probe.host && host.port === probe.port;
    if (!sameTarget || !host.trusted) return 'new';
    return host.fingerprint === probe.fingerprint ? 'same' : 'changed';
  }

  function paintCheck() {
    const t = trustState();
    goBtn.textContent = t === 'new' ? 'Trust, save & connect' : t === 'changed' ? 'Trust new key & connect' : 'Save & connect';
    if (jumpHost()) {
      check.className = 'check';
      check.replaceChildren(h('strong', {}, `Reached through ${jumpHost().name}`),
        h('span', {}, `Cotta can't check this server from here. ${jumpHost().name} looks up the host, and Cotta checks the server's identity when you connect, before it signs in. The first time, it shows you the fingerprint.`));
      return;
    }
    if (!probe) { check.className = 'check'; check.replaceChildren('Enter a host and Cotta will check it.'); return; }
    if (!probe.reachable) {
      check.className = 'check warn';
      check.replaceChildren(h('strong', {}, 'Not reachable right now'), h('span', {}, probe.error), h('span', {}, 'You can still save it; Cotta will ask you to trust its key on first connect.'));
      return;
    }
    const fp = h('span', { class: 'mono' }, `${probe.keyType} ${probe.fingerprint}`);
    if (t === 'changed') {
      check.className = 'check warn';
      check.replaceChildren(h('strong', {}, "This server's key has changed since you trusted it"),
        h('span', {}, 'If you did not reinstall it, do not continue. Trusted before:'), h('span', { class: 'mono' }, host.fingerprint),
        h('span', {}, 'Offered now:'), fp);
    } else if (t === 'same') {
      check.className = 'check ok';
      check.replaceChildren(h('strong', {}, `Reachable from your Cotta server · ${probe.latencyMs} ms`), h('span', {}, 'Its key matches the one you trusted.'));
    } else {
      check.className = 'check ok';
      check.replaceChildren(h('strong', {}, `Reachable from your Cotta server · ${probe.latencyMs} ms`),
        h('span', {}, 'First time seeing this server. Check its fingerprint matches:'), fp);
    }
  }

  async function submit(thenConnect) {
    err.textContent = '';
    if (!form.reportValidity()) return;
    const authType = rKey.checked ? 'key' : rPw.checked ? 'password' : 'ask';
    const body = {
      name: name.value, user: user.value, host: hostIn.value, port: Number(port.value) || 0,
      authType, keyId: authType === 'key' ? Number(keySel.value) : null, password: password.value,
      hostKey: trustState() === 'new' || trustState() === 'changed' ? probe.hostKey : '',
      group: group.chosen(), jumpHostId: jumpHost()?.id ?? null,
    };
    saveBtn.disabled = goBtn.disabled = true;
    try {
      const saved = isNew ? await api('POST', '/api/hosts', body) : await api('PUT', '/api/hosts/' + host.id, body);
      dlg.close();
      await onSaved(saved);
      if (thenConnect) connect(saved);
    } catch (e) {
      err.textContent = e.message;
      saveBtn.disabled = goBtn.disabled = false;
    }
  }

  const form = h('form', { onsubmit: (ev) => { ev.preventDefault(); submit(true); } },
    h('div', { class: 'dialog-head' }, h('h2', {}, isNew ? 'Add a server' : `Edit ${host.name}`),
      h('button', { class: 'btn ghost icon-only', type: 'button', 'aria-label': 'Close', onclick: () => dlg.close() }, icon('close'))),
    isNew && h('label', { class: 'field' }, h('span', {}, 'Paste anything'), paste),
    isNew && pasteNote,
    h('div', { class: 'row3' },
      h('label', { class: 'field' }, h('span', {}, 'User'), user),
      h('label', { class: 'field' }, h('span', {}, 'Host'), hostIn),
      h('label', { class: 'field' }, h('span', {}, 'Port'), port)),
    others.length > 0 && h('label', { class: 'field' }, h('span', {}, 'Connect through'), jump),
    h('fieldset', {}, h('legend', {}, 'Sign in with'),
      h('label', { class: 'choice' }, rKey, h('b', {}, 'Key'), state.keys.length ? keySel : h('small', {}, 'No keys yet — add one under Keys')),
      h('label', { class: 'choice' }, rPw, h('b', {}, 'Password'), password),
      h('label', { class: 'choice' }, rAsk, h('b', {}, 'Ask each time'), h('small', {}, 'nothing saved'))),
    check,
    h('label', { class: 'field' }, h('span', {}, 'Name'), name),
    group.el,
    err,
    h('div', { class: 'dialog-actions' },
      !isNew && h('button', {
        class: 'btn danger', type: 'button', style: 'margin-right:auto',
        onclick: async () => {
          const ok = await modal({ title: `Delete ${host.name}?`, body: h('p', { class: 'muted' }, 'Its saved password and trusted key are removed. Running sessions are not affected.'), actions: [{ label: 'Cancel', value: false }, { label: 'Delete', primary: true, value: true }] });
          if (!ok) return;
          try { await api('DELETE', '/api/hosts/' + host.id); dlg.close(); onSaved(); } catch (e) { err.textContent = e.message; }
        },
      }, 'Delete'),
      saveBtn, goBtn));

  const dlg = h('dialog', { onclose: () => dlg.remove() }, form);
  document.body.append(dlg);
  syncAuth();
  dlg.showModal();
  if (v.host) runProbe();
  (isNew && !pasted ? paste : v.user ? name : user).focus();
}

// ---------- import from an SSH config ----------
// The server reads the file into a list; what is ticked is added in one go.
// Every name and value shown comes from the file, and is only ever added as text.

const MAX_CONFIG_BYTES = 512 * 1024; // the server's limit too

async function openImportDialog({ onImported }) {
  try {
    [state.keys, state.hosts] = await Promise.all([api('GET', '/api/keys'), api('GET', '/api/hosts')]);
  } catch (e) { if (e.status !== 401) toast(e.message); return; }

  let servers = [], warnings = [], byName = new Map();
  let shownText = null;       // the text the list was made from
  const ticks = new Map();    // name → what the person chose; others keep the default
  const wanted = new Set();   // ticked by hand while shown as already saved
  let previewSeq = 0, previewUser = '', busy = false; // previewUser: the one the list was made with

  const text = h('textarea', { class: 'input mono import-text', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', autocorrect: 'off', placeholder: 'Host web\n  HostName web.example.com\n  User deploy' });
  const file = h('input', { type: 'file', hidden: true, onchange: () => readFile() });
  const err = h('p', { class: 'error', role: 'alert' });

  const user = h('input', { class: 'input mono', type: 'text', autocapitalize: 'off', autocomplete: 'off', autocorrect: 'off', spellcheck: 'false', 'aria-describedby': 'import-user-hint', oninput: () => { err.textContent = ''; refresh(); } });
  const userField = h('div', { class: 'field' },
    h('label', { class: 'field' }, h('span', {}, 'User name for servers that don\'t name one'), user),
    h('small', { class: 'field-hint', id: 'import-user-hint' }, 'ssh would use the name you are signed in with on your computer. Cotta can\'t know it.'));

  const radio = (val) => h('input', { type: 'radio', name: 'import-auth', value: val, checked: val === (state.keys.length ? 'key' : 'ask'), onchange: () => { keySel.style.display = rKey.checked ? '' : 'none'; } });
  const rKey = radio('key'), rAsk = radio('ask');
  rKey.disabled = !state.keys.length;
  const keySel = h('select', { class: 'input', 'aria-label': 'Key' }, state.keys.map((k) => h('option', { value: String(k.id) }, k.name)));
  keySel.style.display = rKey.checked ? '' : 'none';
  const group = groupField('');

  const warnBox = h('div', { class: 'check warn import-warnings', role: 'group', 'aria-label': 'Warnings', tabindex: 0 });
  const count = h('p', { class: 'muted import-count', role: 'status' });
  const note = h('p', { class: 'import-note', role: 'status' });
  const list = h('ul', { class: 'import-list', 'aria-label': 'Servers found' });
  const pickAll = (on) => {
    wanted.clear();
    for (const s of servers) ticks.set(s.name, on && !s.problem && s.savedId == null);
    if (on) for (const s of servers) if (ticked(s)) bring(s);
    note.textContent = '';
    paintList();
  };

  const ticked = (s) => !s.problem && (ticks.get(s.name) ?? s.savedId == null);
  // The jump hosts s can't do without: those on its way that aren't saved yet.
  function needs(s) {
    const out = [];
    for (let via = byName.get(s.via); via && via.savedId == null; via = byName.get(via.via)) out.push(via);
    return out;
  }
  // bring ticks what s needs and returns the names of what that added.
  function bring(s) {
    const added = needs(s).filter((v) => !ticked(v));
    for (const v of added) ticks.set(v.name, true);
    return added.map((v) => v.name);
  }
  function toggle(s, on) {
    ticks.set(s.name, on);
    if (on && s.savedId != null) wanted.add(s.name); else wanted.delete(s.name);
    note.textContent = '';
    if (on) {
      const added = bring(s);
      if (added.length) note.textContent = `Also ticked ${added.join(', ')}, which ${s.name} connects through.`;
    } else {
      const dropped = servers.filter((x) => ticked(x) && needs(x).includes(s));
      for (const x of dropped) ticks.set(x.name, false);
      if (dropped.length) note.textContent = `Also unticked ${dropped.map((x) => x.name).join(', ')}, which can't connect without ${s.name}.`;
    }
    paintList();
  }

  function row(s, i) {
    const who = s.user || user.value.trim();
    const box = h('input', { type: 'checkbox', checked: ticked(s), disabled: !!s.problem, 'data-name': s.name, 'aria-labelledby': `import-name-${i}`, 'aria-describedby': `import-about-${i}`, onchange: (ev) => toggle(s, ev.currentTarget.checked) });
    const neededBy = s.savedId == null ? servers.filter((x) => ticked(x) && needs(x).includes(s)).map((x) => x.name) : [];
    const via = byName.get(s.via);
    return h('li', {}, h('label', { class: 'import-row' + (s.problem ? ' off' : '') }, box,
      h('span', { class: 'import-text-cell' },
        h('span', { class: 'import-title' }, h('strong', { id: `import-name-${i}` }, s.name),
          s.savedId != null && h('span', { class: 'pill' }, 'Already saved')),
        h('span', { class: 'import-about', id: `import-about-${i}` },
          !s.problem && h('span', { class: 'mono' }, who ? addrOf({ ...s, user: who }) : `${s.host}${s.port === 22 ? '' : ', port ' + s.port}`),
          via && h('span', {}, `via ${via.name}${via.savedId != null && !ticked(via) ? ' (already saved)' : ''}`),
          s.identityFile && h('span', {}, `Key file: ${s.identityFile}`),
          neededBy.length > 0 && h('span', { class: 'import-needed' }, `Needed by ${neededBy.join(', ')}`),
          s.problem && h('span', { class: 'import-problem' }, `Can't be added. ${s.problem}`)))));
  }

  function paintList() {
    const at = document.activeElement?.dataset?.name;
    const scroll = list.scrollTop;
    list.replaceChildren(...servers.map(row));
    list.scrollTop = scroll;
    if (at != null) [...list.querySelectorAll('input')].find((el) => el.dataset.name === at)?.focus({ preventScroll: true });
    const n = servers.filter(ticked).length;
    count.textContent = `${n} of ${servers.length} ticked`;
    addBtn.textContent = busy ? 'Adding…' : n === 1 ? 'Add 1 server' : n ? `Add ${n} servers` : 'Add servers';
    addBtn.disabled = busy || !n;
  }

  // While adding, nothing may change what is being added.
  function setBusy(on) {
    busy = on;
    second.inert = on;
    backBtn.disabled = on;
    paintList();
  }

  function paint() {
    warnBox.hidden = !warnings.length;
    warnBox.replaceChildren(...warnings.map((w) => h('span', {}, w)));
    userField.hidden = !servers.some((s) => !s.problem && !s.user);
    paintList();
  }

  // preview asks the server what is in the text. It resolves with false when it
  // couldn't, or when a later call has taken over.
  async function preview() {
    const seq = ++previewSeq;
    const sent = text.value, as = user.value.trim();
    try {
      const r = await api('POST', '/api/import/preview', { text: sent, user: as });
      if (seq !== previewSeq) return false;
      shownText = sent;
      previewUser = as;
      const was = byName;
      servers = r.servers;
      warnings = r.warnings;
      byName = new Map(servers.map((s) => [s.name, s]));
      // A tick from before a server was known to be saved doesn't carry over.
      for (const s of servers) if (s.savedId != null && was.get(s.name)?.savedId == null && !wanted.has(s.name)) ticks.delete(s.name);
      for (const s of servers) if (ticked(s)) bring(s);
      return true;
    } catch (e) {
      if (seq === previewSeq) err.textContent = e.message;
      return false;
    }
  }
  // Which servers are already saved depends on the user name typed.
  const later = debounce(async () => { if (await preview()) paint(); }, 300);
  function refresh() { paintList(); later(); }

  async function find() {
    later.cancel();
    err.textContent = '';
    if (!text.value.trim()) { err.textContent = 'Paste your config, or choose the file.'; text.focus(); return; }
    if (new Blob([text.value]).size > MAX_CONFIG_BYTES) { err.textContent = 'That is too big for an SSH config.'; return; }
    if (text.value !== shownText) { ticks.clear(); wanted.clear(); }
    await withBusy(findBtn, 'Reading…', async () => {
      if (!await preview() || !dlg.open) return;
      if (!servers.length) {
        err.textContent = ['No servers found. A server is a "Host" line with a name that has no * or ? in it.', ...warnings].join(' ');
        return;
      }
      note.textContent = '';
      paint();
      show(true);
      (list.querySelector('input:not(:disabled)') || backBtn).focus();
    });
  }

  async function readFile() {
    const f = file.files[0];
    file.value = '';
    if (!f) return;
    err.textContent = '';
    if (f.size > MAX_CONFIG_BYTES) { err.textContent = 'That is too big for an SSH config.'; return; }
    try { text.value = await f.text(); } catch { err.textContent = "Couldn't read that file."; return; }
    find();
  }

  async function add() {
    err.textContent = '';
    // The list is brought up to date here if need be; nothing else may do it.
    later.cancel();
    previewSeq++;
    const from = document.activeElement;
    setBusy(true);
    const focus = await send();
    if (!dlg.open) return;
    setBusy(false);
    (focus || (from.isConnected ? from : addBtn)).focus();
  }

  // send adds what is ticked. If it can't, it says why and may resolve with the
  // field to put that right in.
  async function send() {
    const fallback = user.value.trim();
    // What is already saved has to be as of the name just typed.
    if (fallback !== previewUser) {
      if (!await preview() || !dlg.open) return;
      paint();
    }
    const chosen = servers.filter(ticked);
    if (!chosen.length) {
      err.textContent = 'Nothing left to add: what was ticked is already saved.';
      return;
    }
    if (!fallback && chosen.some((s) => !s.user)) {
      err.textContent = 'Enter the user name for servers that don\'t name one.';
      return user;
    }
    const inList = new Set(chosen.map((s) => s.name));
    const body = {
      servers: chosen.map((s) => ({
        name: s.name, user: s.user || fallback, host: s.host, port: s.port,
        via: inList.has(s.via) ? s.via : '',
        jumpHostId: s.via && !inList.has(s.via) ? byName.get(s.via).savedId : null,
      })),
      authType: rKey.checked ? 'key' : 'ask',
      keyId: rKey.checked ? Number(keySel.value) : null,
      group: group.chosen(),
    };
    try {
      const r = await api('POST', '/api/import', body);
      dlg.close();
      await onImported(r.servers);
    } catch (e) {
      err.textContent = e.message;
    }
  }

  const findBtn = h('button', { class: 'btn primary', type: 'submit' }, 'Find servers');
  const addBtn = h('button', { class: 'btn primary', type: 'submit' }, 'Add servers');
  const backBtn = h('button', { class: 'btn quiet', type: 'button', style: 'margin-right:auto', onclick: () => { err.textContent = ''; show(false); text.focus(); } }, 'Back');
  const cancel = () => h('button', { class: 'btn quiet', type: 'button', onclick: () => dlg.close() }, 'Cancel');

  const first = h('div', { class: 'import-step' },
    h('p', { class: 'muted' }, 'Your SSH config is the file called ', h('code', {}, 'config'), ' in the ', h('code', {}, '.ssh'), ' folder of your home folder. Cotta reads it to list your servers and doesn\'t keep it.'),
    h('label', { class: 'field' }, h('span', {}, 'Paste your config'), text),
    h('div', {}, h('button', { class: 'btn outline', type: 'button', onclick: () => file.click() }, 'Choose file'), file));
  const second = h('div', { class: 'import-step' },
    warnBox,
    h('div', { class: 'import-tools' }, count,
      h('button', { class: 'btn', type: 'button', onclick: () => pickAll(true) }, 'Select all'),
      h('button', { class: 'btn', type: 'button', onclick: () => pickAll(false) }, 'Select none')),
    list, note, userField,
    h('fieldset', {}, h('legend', {}, 'Sign in with'),
      h('label', { class: 'choice' }, rKey, h('b', {}, 'Key'), state.keys.length ? keySel : h('small', {}, 'No keys yet')),
      h('label', { class: 'choice' }, rAsk, h('b', {}, 'Ask each time'), h('small', {}, 'nothing saved')),
      h('small', { class: 'field-hint' }, 'A config doesn\'t contain private key files, so add those under Keys. You can change each server later with Edit.')),
    group.el);
  const actions = h('div', { class: 'dialog-actions' });

  function show(results) {
    first.hidden = results;
    second.hidden = !results;
    actions.replaceChildren(...(results ? [backBtn, cancel(), addBtn] : [cancel(), findBtn]));
  }

  const dlg = h('dialog', { class: 'import', 'aria-labelledby': 'import-title', onclose: () => dlg.remove() },
    h('form', { novalidate: true, onsubmit: (ev) => { ev.preventDefault(); if (second.hidden) find(); else if (!addBtn.disabled) add(); } },
      h('div', { class: 'dialog-head' }, h('h2', { id: 'import-title' }, 'Import from SSH config'),
        h('button', { class: 'btn ghost icon-only', type: 'button', 'aria-label': 'Close', onclick: () => dlg.close() }, icon('close'))),
      first, second, err, actions));
  show(false);
  document.body.append(dlg);
  dlg.showModal();
  text.focus();
}

// ---------- keys ----------

async function keysView() {
  const list = h('div', { class: 'section' });
  const main = h('main', { class: 'main' },
    h('section', { class: 'section' },
      h('div', { class: 'section-head' }, h('h1', { class: 'title', style: 'display:block' }, 'Keys'),
        h('div', { class: 'card-actions' },
          h('button', { class: 'btn quiet', type: 'button', onclick: importKey }, 'Import a key'),
          h('button', { class: 'btn primary', type: 'button', style: 'flex:none', onclick: generateKey }, 'Generate a key'))),
      h('p', { class: 'muted' }, 'Private keys are stored encrypted in your vault and never leave your Cotta server.')),
    list);

  function paint() {
    list.replaceChildren(...(state.keys.length ? state.keys.map((k) =>
      h('article', { class: 'card' },
        h('div', { class: 'keyrow' },
          h('div', { class: 'card-text' }, h('strong', {}, k.name), h('span', { class: 'mono' }, `${k.keyType} ${k.fingerprint}`)),
          h('button', { class: 'btn', type: 'button', onclick: () => copy(k.publicKey) }, 'Copy public key'),
          h('button', {
            class: 'btn danger', type: 'button',
            onclick: async () => {
              const ok = await modal({ title: `Delete ${k.name}?`, body: h('p', { class: 'muted' }, 'Servers that sign in with this key will need another way in.'), actions: [{ label: 'Cancel', value: false }, { label: 'Delete', primary: true, value: true }] });
              if (ok) { try { await api('DELETE', '/api/keys/' + k.id); } catch (e) { toast(e.message); } load(); }
            },
          }, 'Delete'))))
      : [h('div', { class: 'empty' }, h('strong', {}, 'No keys yet'), h('span', {}, 'Generate one here and add its public half to your servers, or import a key you already use.'))]));
  }
  async function load() {
    try { state.keys = await api('GET', '/api/keys'); paint(); } catch { /* handled by api() */ }
  }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast('Public key copied.'); } catch { toast('Copy failed — select the key text instead.'); }
  }

  async function generateKey() {
    const name = h('input', { class: 'input', type: 'text', required: true, placeholder: 'e.g. cotta' });
    setTimeout(() => name.focus());
    const val = await modal({ title: 'Generate a key', body: [h('p', { class: 'muted' }, 'Creates a new ed25519 key pair inside your vault.'), h('label', { class: 'field' }, h('span', {}, 'Name'), name)], actions: [{ label: 'Cancel', value: null }, { label: 'Generate', primary: true, value: () => name.value.trim() }] });
    if (!val) return;
    try {
      const k = await api('POST', '/api/keys', { name: val, generate: true });
      await load();
      await modal({
        title: 'Add this to your server',
        body: [h('p', { class: 'muted' }, 'Append this line to ~/.ssh/authorized_keys on each server that should accept the key.'), h('div', { class: 'pubkey' }, k.publicKey)],
        actions: [{ label: 'Done', value: null }, { label: 'Copy', primary: true, value: () => { copy(k.publicKey); return null; } }],
      });
    } catch (e) { toast(e.message); }
  }

  async function importKey(_ev, carry = {}) {
    const name = h('input', { class: 'input', type: 'text', required: true, value: carry.name || '' });
    const pem = h('textarea', { class: 'input mono', required: true, spellcheck: 'false', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----' });
    pem.value = carry.pem || '';
    const pass = h('input', { class: 'input', type: 'password', autocomplete: 'off', placeholder: 'Only if the key has one' });
    setTimeout(() => (carry.needPass ? pass : name).focus());
    const val = await modal({
      title: 'Import a key',
      body: [carry.error && h('p', { class: 'error' }, carry.error),
        h('label', { class: 'field' }, h('span', {}, 'Name'), name),
        h('label', { class: 'field' }, h('span', {}, 'Private key'), pem),
        h('label', { class: 'field' }, h('span', {}, 'Key passphrase'), pass)],
      actions: [{ label: 'Cancel', value: null }, { label: 'Import', primary: true, value: () => ({ name: name.value.trim(), pem: pem.value, pass: pass.value }) }],
    });
    if (!val) return;
    try {
      await api('POST', '/api/keys', { name: val.name, privateKey: val.pem, passphrase: val.pass });
      load();
    } catch (e) {
      if (e.status !== 401) importKey(null, { name: val.name, pem: val.pem, error: e.message, needPass: e.code === 'key_passphrase' });
    }
  }

  mount(shell('keys', main));
  paint();
  load();
}

// ---------- vault & backup ----------

function vaultView() {
  const cur = h('input', { id: 'vp-cur', class: 'input', type: 'password', autocomplete: 'current-password' });
  const next = h('input', { id: 'vp-new', class: 'input', type: 'password', autocomplete: 'new-password', placeholder: 'At least 8 characters' });
  const again = h('input', { id: 'vp-again', class: 'input', type: 'password', autocomplete: 'new-password' });
  const passErr = h('p', { class: 'error', role: 'alert' });
  const saveBtn = h('button', { class: 'btn primary', type: 'submit' }, 'Change passphrase');

  const passForm = h('form', {
    class: 'vault-form',
    novalidate: true,
    onsubmit: async (ev) => {
      ev.preventDefault();
      passErr.textContent = '';
      if (!cur.value) { passErr.textContent = 'Enter your current passphrase.'; cur.focus(); return; }
      if (next.value.length < 8) { passErr.textContent = 'Use at least 8 characters.'; next.focus(); return; }
      if (next.value !== again.value) { passErr.textContent = "Those two don't match."; again.focus(); return; }
      await withBusy(saveBtn, 'Changing…', async () => {
        try {
          await api('POST', '/api/passphrase', { current: cur.value, new: next.value });
          cur.value = next.value = again.value = '';
          toast('Master passphrase changed. Other browsers have been signed out.');
        } catch (e) {
          if (e.status !== 401) {
            passErr.textContent = e.message;
            if (e.code === 'wrong_passphrase') cur.focus();
          }
        }
      });
    },
  },
    h('div', { class: 'check warn' },
      h('strong', {}, 'A forgotten passphrase cannot be recovered.'),
      h('span', {}, 'Changing it signs every other browser out and detaches their terminals. Running sessions stay alive on your Cotta server.')),
    h('label', { class: 'field' }, h('span', {}, 'Current passphrase'), cur),
    h('label', { class: 'field' }, h('span', {}, 'New passphrase'), next),
    h('label', { class: 'field' }, h('span', {}, 'Type new passphrase again'), again),
    passErr,
    h('div', { class: 'vault-actions' }, saveBtn));

  const bakErr = h('p', { class: 'error', role: 'alert' });
  const bakBtn = h('button', {
    class: 'btn primary',
    type: 'button',
    onclick: () => withBusy(bakBtn, 'Preparing backup…', downloadBackup),
  }, 'Download backup');

  async function downloadBackup() {
    bakErr.textContent = '';
    let res;
    try {
      res = await fetch('/api/backup', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Cotta': '1' },
      });
    } catch {
      bakErr.textContent = "Can't reach your Cotta server.";
      return;
    }
    if (!res.ok) {
      let data = {};
      try { data = await res.json(); } catch { /* empty or non-JSON body */ }
      if (res.status === 401 && unlocked) { unlocked = false; boot(); return; }
      bakErr.textContent = data.error || "Couldn't download the backup.";
      return;
    }
    const blob = await res.blob();
    const cd = res.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename="?([^";]+)"?/i);
    const name = m ? m[1] : `cotta-backup-${new Date().toISOString().slice(0, 10)}.db`;
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: name, style: 'display:none' });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    toast(`Backup downloaded (${name}).`);
  }

  const main = h('main', { class: 'main' },
    h('section', { class: 'section' },
      h('h1', { class: 'title', style: 'display:block' }, 'Vault & backup'),
      h('p', { class: 'muted' }, 'Change your master passphrase or download a consistent copy of your Cotta database.')),
    h('div', { class: 'vault-grid' },
      h('article', { class: 'card' },
        h('h2', {}, 'Master passphrase'),
        passForm),
      h('article', { class: 'card' },
        h('h2', {}, 'Download a backup'),
        h('p', { class: 'muted' }, 'Downloads one consistent snapshot of your database while Cotta keeps running.'),
        h('ul', { class: 'backup-notes' },
          h('li', {}, h('strong', {}, 'Secrets stay encrypted: '), 'passwords, private keys and saved commands remain encrypted inside the file.'),
          h('li', {}, h('strong', {}, 'Keep it private: '), 'server names, user names and addresses are readable in the file.'),
          h('li', {}, h('strong', {}, 'Passphrase at backup time: '), 'the backup opens with the master passphrase in use when it was made — changing your passphrase later does not change old backups.')),
        bakErr,
        h('div', { class: 'vault-actions' }, bakBtn))));

  mount(shell('vault', main));
}

// ---------- files (SFTP over the session's connection) ----------

function formatSize(n) {
  if (n < 1000) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1000; i++; } while (n >= 1000 && i < units.length - 1);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

function formatWhen(iso) {
  const d = new Date(iso), now = new Date();
  const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const days = Math.floor((new Date(now.getFullYear(), now.getMonth(), now.getDate()) - new Date(d.getFullYear(), d.getMonth(), d.getDate())) / 86400000);
  if (days === 0) return `Today ${time}`;
  if (days === 1) return `Yesterday ${time}`;
  return d.toLocaleDateString([], d.getFullYear() === now.getFullYear() ? { day: 'numeric', month: 'short' } : { day: 'numeric', month: 'short', year: 'numeric' });
}

const UPLOAD_CHUNK = 8 * 1024 * 1024; // small enough for any proxy's body limit
const UPLOAD_TEMP = (name) => `.${name}.cotta-upload`;

// filesPane builds the Files view for one session. Nothing is loaded until
// show() is first called.
function filesPane(sessionId) {
  const base = `/api/sessions/${sessionId}/files`;
  let cwd = '', entries = [], selected = new Set(), showHidden = false;
  let loaded = false, dead = false, dragDepth = 0, nextId = 1, pumping = false;
  const transfers = []; // { id, file, dir, name, overwrite, sent, status, error, xhr }

  const crumbs = h('nav', { class: 'crumbs', 'aria-label': 'Folder' });
  const picker = h('input', { type: 'file', multiple: true, class: 'sr', tabindex: '-1', onchange: () => { addFiles([...picker.files]); picker.value = ''; } });
  const hiddenBtn = h('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', onclick: () => { showHidden = !showHidden; hiddenBtn.setAttribute('aria-pressed', String(showHidden)); paintList(); } }, 'Hidden files');
  const bar = h('div', { class: 'files-bar' }, crumbs,
    h('div', { class: 'files-tools' },
      hiddenBtn,
      h('button', { class: 'btn', type: 'button', onclick: newFolder }, 'New folder'),
      h('button', { class: 'btn primary', type: 'button', onclick: () => picker.click() }, 'Upload'), picker));
  const selBar = h('div', { class: 'files-select', style: 'display:none' });
  const list = h('div', { class: 'files-list' });
  const dropOverlay = h('div', { class: 'drop-overlay', style: 'display:none' });
  const main = h('section', { class: 'files-main', 'aria-label': 'Files on the server' }, bar, selBar,
    h('div', { class: 'files-cols', 'aria-hidden': 'true' }, h('span', {}), h('span', {}), h('span', {}, 'Name'), h('span', {}, 'Size'), h('span', {}, 'Modified'), h('span', {}, 'Permissions')),
    list, dropOverlay);
  const tray = h('aside', { class: 'tray', 'aria-label': 'Transfers' });
  const el = h('div', { class: 'files', style: 'display:none' }, main, tray);

  const visible = () => entries.filter((e) => showHidden || !e.name.startsWith('.'));
  const join = (dir, name) => (dir.endsWith('/') ? dir : dir + '/') + name;

  // ---- listing ----

  async function load(path) {
    list.replaceChildren(h('div', { class: 'files-note' }, 'Loading…'));
    try {
      const res = await api('GET', base + (path ? '?path=' + encodeURIComponent(path) : ''));
      if (dead) return;
      cwd = res.path;
      entries = res.entries;
      selected = new Set();
      paintCrumbs();
      paintList();
    } catch (e) {
      if (dead || e.status === 401) return;
      const fatal = e.code === 'sftp_unavailable' || e.code === 'session_ended';
      bar.style.display = fatal ? 'none' : '';
      selBar.style.display = 'none';
      list.replaceChildren(h('div', { class: 'files-note' },
        h('strong', {}, fatal ? 'No file access here' : "Couldn't open that folder"), h('span', {}, e.message),
        !fatal && h('button', { class: 'btn', type: 'button', onclick: () => load(cwd) }, cwd ? 'Back to ' + cwd : 'Try again')));
    }
  }
  const refresh = () => load(cwd);

  function paintCrumbs() {
    const parts = cwd.split('/').filter(Boolean);
    crumbs.replaceChildren(
      h('button', { class: 'crumb', type: 'button', 'aria-label': 'Root folder', onclick: () => load('/') }, '/'),
      ...parts.flatMap((p, i) => {
        const to = '/' + parts.slice(0, i + 1).join('/');
        const last = i === parts.length - 1;
        return [
          i > 0 ? h('span', { class: 'sep', 'aria-hidden': 'true' }, '/') : null,
          last ? h('span', { class: 'crumb here' }, p) : h('button', { class: 'crumb', type: 'button', onclick: () => load(to) }, p),
        ].filter(Boolean);
      }));
  }

  function paintList() {
    const rows = visible();
    for (const name of [...selected]) if (!rows.some((e) => e.name === name)) selected.delete(name);
    paintSelection();
    if (!rows.length) {
      list.replaceChildren(h('div', { class: 'files-note' },
        h('strong', {}, 'This folder is empty'),
        h('span', {}, entries.length ? 'It only holds hidden files.' : 'Drag files here from your device, or press Upload.')));
      return;
    }
    list.replaceChildren(...rows.map((e) => {
      const box = h('input', { type: 'checkbox', checked: selected.has(e.name), 'aria-label': `Select ${e.name}`, onchange: () => toggle(e.name, box.checked) });
      const label = e.isDir
        ? h('button', { class: 'fname', type: 'button', onclick: () => load(join(cwd, e.name)) }, e.name)
        : h('button', { class: 'fname', type: 'button', onclick: () => { box.checked = !box.checked; toggle(e.name, box.checked); } }, e.name);
      return h('div', { class: 'frow' + (selected.has(e.name) ? ' on' : '') },
        box, h('span', { class: e.isDir ? 'ficon dir' : 'ficon', 'aria-hidden': 'true' }), label,
        h('span', { class: 'fsize mono' }, e.isDir ? '—' : formatSize(e.size)),
        h('span', { class: 'fwhen' }, formatWhen(e.modTime)),
        h('span', { class: 'fmode mono' }, e.mode));
    }));
  }

  function toggle(name, on) {
    if (on) selected.add(name); else selected.delete(name);
    for (const row of list.children) {
      const box = row.querySelector('input[type=checkbox]');
      if (box) row.classList.toggle('on', box.checked);
    }
    paintSelection();
  }

  function paintSelection() {
    const picked = entries.filter((e) => selected.has(e.name));
    selBar.style.display = picked.length ? '' : 'none';
    if (!picked.length) return;
    const bytes = picked.filter((e) => !e.isDir).reduce((sum, e) => sum + e.size, 0);
    selBar.replaceChildren(
      h('span', { class: 'spacer' }, `${picked.length} selected` + (bytes ? ` · ${formatSize(bytes)}` : '')),
      h('button', { class: 'btn quiet', type: 'button', onclick: () => download(picked) }, 'Download'),
      picked.length === 1 ? h('button', { class: 'btn quiet', type: 'button', onclick: () => rename(picked[0]) }, 'Rename') : '',
      h('button', { class: 'btn danger', type: 'button', onclick: () => remove(picked) }, 'Delete'),
      h('button', { class: 'btn ghost icon-only', type: 'button', 'aria-label': 'Clear selection', onclick: () => { selected = new Set(); paintList(); } }, icon('close')));
  }

  // ---- actions ----

  function download(picked) {
    const filesOnly = picked.filter((e) => !e.isDir);
    if (filesOnly.length < picked.length) toast("Folders can't be downloaded yet — open the folder and pick the files.");
    // The browser's own download manager takes over from here.
    filesOnly.forEach((e, i) => setTimeout(() => {
      const a = h('a', { href: `${base}/download?path=${encodeURIComponent(join(cwd, e.name))}`, download: e.name, style: 'display:none' });
      document.body.append(a);
      a.click();
      a.remove();
    }, i * 400));
  }

  async function askName(heading, label, value, action) {
    const input = h('input', { class: 'input', type: 'text', required: true, value, autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
    setTimeout(() => { input.focus(); input.select(); });
    return modal({
      title: heading,
      body: h('label', { class: 'field' }, h('span', {}, label), input),
      actions: [{ label: 'Cancel', value: null }, { label: action, primary: true, value: () => input.value.trim() }],
    });
  }

  async function newFolder() {
    const name = await askName('New folder', `Inside ${cwd}`, '', 'Create');
    if (!name) return;
    try { await api('POST', base + '/mkdir', { dir: cwd, name }); } catch (e) { if (e.status !== 401) toast(e.message); }
    refresh();
  }

  async function rename(entry) {
    const to = await askName(`Rename ${entry.name}`, 'New name', entry.name, 'Rename');
    if (!to || to === entry.name) return;
    try { await api('POST', base + '/rename', { dir: cwd, from: entry.name, to }); } catch (e) { if (e.status !== 401) toast(e.message); }
    refresh();
  }

  async function remove(picked) {
    const folders = picked.filter((e) => e.isDir).length;
    const what = picked.length === 1 ? picked[0].name : `${picked.length} items`;
    const ok = await modal({
      title: `Delete ${what}?`,
      body: h('p', { class: 'muted' }, (folders ? 'Folders are deleted with everything inside them. ' : '') + "This is permanent — the server has no recycle bin."),
      actions: [{ label: 'Cancel', value: false }, { label: 'Delete', primary: true, value: true }],
    });
    if (!ok) return;
    try { await api('POST', base + '/delete', { dir: cwd, names: picked.map((e) => e.name) }); } catch (e) { if (e.status !== 401) toast(e.message); }
    refresh();
  }

  // ---- uploads ----

  async function addFiles(fileList) {
    const dir = cwd;
    if (!dir || !fileList.length) return;
    for (const file of fileList) {
      let overwrite = false;
      if (entries.some((e) => e.name === file.name)) {
        overwrite = await modal({
          title: `Replace ${file.name}?`,
          body: h('p', { class: 'muted' }, `${dir} already has a file with this name. Replacing it can't be undone.`),
          actions: [{ label: 'Skip', value: false }, { label: 'Replace', primary: true, value: true }],
        });
        if (!overwrite) continue;
      }
      transfers.push({ id: nextId++, file, dir, name: file.name, overwrite, sent: 0, status: 'queued', error: '', xhr: null });
    }
    paintTray();
    pump();
  }

  // pump uploads one file at a time, in the order they were added.
  async function pump() {
    if (pumping) return;
    pumping = true;
    for (let t; (t = transfers.find((x) => x.status === 'queued'));) {
      t.status = 'uploading';
      paintTray();
      try {
        await uploadOne(t);
        t.status = 'done';
      } catch (e) {
        if (t.status !== 'cancelled') { t.status = 'failed'; t.error = e.message; }
        // Leave no half-written temporary file behind.
        api('POST', base + '/delete', { dir: t.dir, names: [UPLOAD_TEMP(t.name)] }).catch(() => {});
      }
      t.xhr = null;
      paintTray();
      if (!dead && t.dir === cwd && t.status === 'done') refresh();
    }
    pumping = false;
  }

  async function uploadOne(t) {
    let offset = 0;
    do {
      const blob = t.file.slice(offset, offset + UPLOAD_CHUNK);
      const final = offset + blob.size >= t.file.size;
      const q = new URLSearchParams({ dir: t.dir, name: t.name, offset: String(offset) });
      if (final) q.set('final', '1');
      if (t.overwrite) q.set('overwrite', '1');
      const start = offset;
      await new Promise((resolve, reject) => {
        const xhr = t.xhr = new XMLHttpRequest(); // fetch can't report upload progress
        xhr.open('POST', `${base}/upload?${q}`);
        xhr.setRequestHeader('X-Cotta', '1');
        xhr.upload.onprogress = (ev) => { t.sent = start + ev.loaded; paintTraySoon(); };
        xhr.onload = () => {
          if (xhr.status === 200) return resolve();
          let msg = 'The upload failed.';
          try { msg = JSON.parse(xhr.responseText).error || msg; } catch { /* not JSON */ }
          if (xhr.status === 401) boot();
          reject(new Error(msg));
        };
        xhr.onerror = () => reject(new Error("Lost contact with your Cotta server."));
        xhr.onabort = () => reject(new Error('Cancelled'));
        xhr.send(blob);
      });
      offset += blob.size;
      t.sent = offset;
    } while (offset < t.file.size);
  }

  function cancel(t) {
    if (t.status === 'queued') t.status = 'cancelled';
    else if (t.status === 'uploading') { t.status = 'cancelled'; t.xhr?.abort(); }
    paintTray();
  }

  let trayTimer = 0;
  function paintTraySoon() { if (!trayTimer) trayTimer = setTimeout(() => { trayTimer = 0; paintTray(); }, 150); }

  function paintTray() {
    if (dead) return;
    tray.style.display = transfers.length ? '' : 'none';
    const running = transfers.filter((t) => t.status === 'uploading' || t.status === 'queued').length;
    const label = { queued: 'Queued', done: 'Done', failed: 'Failed', cancelled: 'Cancelled' };
    tray.replaceChildren(
      h('div', { class: 'tray-head' }, h('strong', {}, 'Transfers'), h('span', { class: 'muted' }, running ? `${running} to go` : 'All finished')),
      ...transfers.map((t) => {
        const pct = t.file.size ? Math.min(100, Math.round((t.sent / t.file.size) * 100)) : (t.status === 'done' ? 100 : 0);
        const active = t.status === 'uploading' || t.status === 'queued';
        return h('div', { class: 'titem ' + t.status },
          h('div', { class: 'trow' }, h('span', { class: 'mono tname' }, t.name), h('span', { class: 'tstate' }, t.status === 'uploading' ? `${pct}%` : label[t.status])),
          h('div', { class: 'tbar' }, h('div', { style: `width:${t.status === 'done' ? 100 : pct}%` })),
          h('div', { class: 'trow tmeta' },
            h('span', {}, t.status === 'failed' ? t.error : `To ${t.dir} · ${t.status === 'uploading' ? formatSize(t.sent) + ' of ' : ''}${formatSize(t.file.size)}`),
            active ? h('button', { type: 'button', onclick: () => cancel(t) }, 'Cancel') : ''));
      }),
      transfers.some((t) => t.status !== 'uploading' && t.status !== 'queued')
        ? h('button', { class: 'btn', type: 'button', onclick: () => { for (let i = transfers.length - 1; i >= 0; i--) if (!['uploading', 'queued'].includes(transfers[i].status)) transfers.splice(i, 1); paintTray(); } }, 'Clear finished')
        : '');
  }

  // ---- drag and drop from the device ----

  const hasFiles = (ev) => [...(ev.dataTransfer?.types || [])].includes('Files');
  el.addEventListener('dragenter', (ev) => {
    if (!hasFiles(ev) || !cwd) return;
    ev.preventDefault();
    dragDepth++;
    dropOverlay.replaceChildren(h('strong', {}, 'Drop to upload'), h('span', { class: 'mono' }, cwd));
    dropOverlay.style.display = '';
  });
  el.addEventListener('dragover', (ev) => { if (hasFiles(ev)) ev.preventDefault(); });
  el.addEventListener('dragleave', () => { if (dragDepth && --dragDepth === 0) dropOverlay.style.display = 'none'; });
  el.addEventListener('drop', (ev) => {
    if (!hasFiles(ev)) return;
    ev.preventDefault();
    dragDepth = 0;
    dropOverlay.style.display = 'none';
    const items = [...(ev.dataTransfer.items || [])];
    const folders = items.filter((it) => it.webkitGetAsEntry?.()?.isDirectory).length;
    const files = [...ev.dataTransfer.files].filter((f, i) => !items[i]?.webkitGetAsEntry?.()?.isDirectory);
    if (folders) toast("Folders can't be uploaded yet — drop the files inside instead.");
    addFiles(files);
  });

  // Leaving the page would cut uploads short; make the browser ask first.
  const warnUnload = (ev) => { if (transfers.some((t) => t.status === 'uploading' || t.status === 'queued')) ev.preventDefault(); };
  window.addEventListener('beforeunload', warnUnload);

  paintTray();
  return {
    el,
    show() { if (!loaded) { loaded = true; load(''); } },
    destroy() {
      dead = true;
      window.removeEventListener('beforeunload', warnUnload);
      for (const t of transfers) cancel(t);
    },
  };
}

// ---------- session (terminal) ----------

const THEME = {
  background: '#1F1612', foreground: '#EADCCF', cursor: '#EADCCF', cursorAccent: '#1F1612', selectionBackground: '#5A4438',
  black: '#1F1612', red: '#E06C5A', green: '#9DC183', yellow: '#E5B567', blue: '#7FA6C9', magenta: '#C792B4', cyan: '#7FBFB3', white: '#EADCCF',
  brightBlack: '#A8917F', brightRed: '#F08A78', brightGreen: '#B5D69B', brightYellow: '#F2CD8A', brightBlue: '#9CC0E0', brightMagenta: '#DDB0CE', brightCyan: '#9FD8CD', brightWhite: '#FFF6EF',
};
const CLOSE_ENDED = 4000;

async function sessionView(id, mode = 'terminal') {
  let fit = null;
  // gone: this view was replaced. closed: stop reconnecting (gone, or the session ended).
  let gone = false, closed = false, ws = null, attempt = 0, pingTimer = 0, pongTimer = 0, retryTimer = 0, listTimer = 0, ctrl = false, noted = false;
  let term = null, ro = null;
  const enc = new TextEncoder();

  const tabs = h('div', { class: 'session-tabs', role: 'tablist', 'aria-label': 'Running sessions' });
  const title = h('strong', {}, '…');
  const addr = h('span', { class: 'addr' });
  const pill = h('span', { class: 'pill busy' }, 'Connecting…');
  const devices = h('span', { class: 'pill busy', style: 'display:none' });
  const note = h('div', { class: 'term-note', style: 'display:none' });
  const termEl = h('div', { class: 'term' });
  const overlay = h('div', { class: 'term-overlay', style: 'display:none' });
  const ctrlBtn = h('button', { type: 'button', 'aria-pressed': 'false' }, 'ctrl');

  const keyBtn = (label, seq, aria) => h('button', {
    type: 'button', 'aria-label': aria || null,
    onpointerdown: (ev) => ev.preventDefault(), // keep focus (and the on-screen keyboard) on the terminal
    onclick: () => { send(enc.encode(typeof seq === 'function' ? seq() : seq)); term.focus(); },
  }, label);
  const arrow = (c) => () => (term.modes.applicationCursorKeysMode ? '\x1bO' : '\x1b[') + c;
  ctrlBtn.addEventListener('pointerdown', (ev) => ev.preventDefault());
  ctrlBtn.addEventListener('click', () => { setCtrl(!ctrl); term.focus(); });
  const keys = h('div', { class: 'keys', role: 'toolbar', 'aria-label': 'Extra keys' },
    keyBtn('esc', '\x1b'), ctrlBtn, keyBtn('tab', '\t'),
    keyBtn(icon('left'), arrow('D'), 'Left'), keyBtn(icon('up'), arrow('A'), 'Up'),
    keyBtn(icon('down'), arrow('B'), 'Down'), keyBtn(icon('right'), arrow('C'), 'Right'),
    keyBtn('|', '|'), keyBtn('~', '~'), keyBtn('/', '/'));

  // Saved commands: one press types the command and presses Enter.
  const cmdBar = h('div', { class: 'cmds', role: 'toolbar', 'aria-label': 'Saved commands' });
  let hostId = null, commands = [], editingCmds = false;
  const keepFocus = (ev) => ev.preventDefault(); // don't take focus (or the on-screen keyboard) from the terminal

  function paintCmds() {
    cmdBar.className = 'cmds' + (editingCmds ? ' editing' : '');
    cmdBar.replaceChildren(...[
      h('button', { class: 'cmd clip', type: 'button', title: 'Review your clipboard, then send it', onpointerdown: keepFocus, onclick: openClipboard }, icon('clipboard'), 'Clipboard'),
      ...commands.map((c) => h('button', {
        class: 'cmd', type: 'button', title: editingCmds ? 'Edit this command' : c.command,
        onpointerdown: keepFocus,
        onclick: () => (editingCmds ? editCommand(c) : sendDialog({ title: c.label || 'Send saved command', text: c.command, enter: true })),
      }, c.label || c.command.split('\n')[0])),
      h('button', { class: 'tool', type: 'button', onpointerdown: keepFocus, onclick: () => editCommand(null) }, commands.length ? '+ Add' : '+ Save a command'),
      commands.length ? h('button', { class: 'tool', type: 'button', 'aria-pressed': String(editingCmds), onpointerdown: keepFocus, onclick: () => { editingCmds = !editingCmds; paintCmds(); } }, editingCmds ? 'Done' : 'Edit') : null,
      editingCmds ? h('span', { class: 'hint' }, 'Pick a command to change it') : null,
    ].filter(Boolean)); // replaceChildren would print a bare null as text
  }

  // sendDialog is the only route for pasted or saved text into the session:
  // it shows the text so it can be checked or changed, and nothing is sent
  // until Send is pressed.
  let sendOpen = false;
  async function sendDialog({ title: heading, text, enter, hint }) {
    if (sendOpen || !term) return;
    sendOpen = true;
    const area = h('textarea', { class: 'input mono', required: true, spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off' });
    area.value = text;
    area.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); area.form.requestSubmit(); }
    });
    const tick = h('input', { type: 'checkbox', checked: enter });
    setTimeout(() => area.focus());
    const val = await modal({
      title: heading,
      body: [
        hint && h('p', { class: 'muted' }, hint),
        h('label', { class: 'field' }, h('span', {}, `Will be typed into ${title.textContent}`), area),
        h('label', { class: 'tick' }, tick, 'Press Enter after sending'),
      ],
      actions: [{ label: 'Cancel', value: null }, { label: 'Send', primary: true, value: () => ({ text: area.value, enter: tick.checked }) }],
    });
    sendOpen = false;
    if (gone) return;
    if (val && val.text) {
      term.paste(val.text); // honours the remote app's bracketed-paste mode
      if (val.enter) send(enc.encode('\r'));
    }
    term.focus();
  }

  async function openClipboard() {
    let text = '', hint = '';
    try {
      if (!navigator.clipboard?.readText) throw new Error('unavailable');
      text = await navigator.clipboard.readText();
      if (!text) hint = 'Your clipboard has no text in it. Type or paste below.';
    } catch {
      hint = "Your browser didn't let Cotta read the clipboard. Paste into the box below instead.";
    }
    sendDialog({ title: 'Send from clipboard', text, enter: false, hint });
  }

  async function loadCmds() {
    if (hostId == null) return;
    try { commands = await api('GET', '/api/commands?hostId=' + hostId); } catch { return; }
    if (!commands.length) editingCmds = false;
    if (!gone) paintCmds();
  }

  async function editCommand(c) {
    const label = h('input', { class: 'input', type: 'text', value: c?.label || '', maxlength: '80', placeholder: 'Optional — shown on the button' });
    const text = h('textarea', { class: 'input mono', required: true, spellcheck: 'false', autocapitalize: 'off', placeholder: 'sudo systemctl restart nginx' });
    text.value = c?.command || '';
    const everywhere = h('input', { type: 'checkbox', checked: c ? c.hostId == null : false });
    setTimeout(() => text.focus());
    const val = await modal({
      title: c ? 'Edit saved command' : 'Save a command',
      body: [
        h('label', { class: 'field' }, h('span', {}, 'Command'), text),
        h('label', { class: 'field' }, h('span', {}, 'Button label'), label),
        h('label', { class: 'tick' }, everywhere, `Show on every server, not just ${title.textContent}`),
        h('p', { class: 'muted' }, 'Pressing the button shows the command so you can check or change it before sending.'),
      ],
      actions: [
        c && { label: 'Delete', value: 'delete', class: 'danger' },
        { label: 'Cancel', value: null },
        { label: 'Save', primary: true, value: () => ({ label: label.value, command: text.value, hostId: everywhere.checked ? null : hostId }) },
      ].filter(Boolean),
    });
    if (!val) { term.focus(); return; }
    try {
      if (val === 'delete') await api('DELETE', '/api/commands/' + c.id);
      else if (c) await api('PUT', '/api/commands/' + c.id, val);
      else await api('POST', '/api/commands', val);
    } catch (e) { if (e.status !== 401) toast(e.message); }
    await loadCmds();
    term.focus();
  }

  // Terminal and Files are two views of the same connection.
  const tabTerm = h('a', { href: '#/s/' + id }, 'Terminal');
  const tabFiles = h('a', { href: '#/s/' + id + '/files' }, 'Files');
  const termWrap = h('section', { class: 'term-wrap', 'aria-label': 'Terminal' }, note, termEl, cmdBar, keys, overlay);
  const files = filesPane(id);

  const root = h('div', { class: 'session' },
    tabs,
    h('div', { class: 'session-head' }, title, addr, pill, devices, h('div', { class: 'spacer' }),
      h('div', { class: 'seg', role: 'group', 'aria-label': 'View' }, tabTerm, tabFiles),
      h('button', {
        class: 'btn danger', type: 'button',
        onclick: async () => { if (await endSession({ id, name: title.textContent })) location.hash = '#/'; },
      }, 'End session')),
    termWrap, files.el);

  function setMode(next) {
    mode = next;
    const onFiles = mode === 'files';
    // The terminal is parked off-screen rather than hidden, so it keeps
    // its size and keeps rendering output while you browse files.
    termWrap.classList.toggle('offstage', onFiles);
    files.el.style.display = onFiles ? '' : 'none';
    tabTerm.toggleAttribute('aria-current', !onFiles);
    tabFiles.toggleAttribute('aria-current', onFiles);
    if (onFiles) files.show();
    else if (term) { fit.fit(); term.focus(); }
  }

  function setCtrl(on) { ctrl = on; ctrlBtn.setAttribute('aria-pressed', String(on)); }
  function setStatus(ok, text) { pill.className = 'pill' + (ok ? '' : ' busy'); pill.textContent = text; }
  function showOverlay(...children) { overlay.replaceChildren(...children); overlay.style.display = ''; }
  function hideOverlay() { overlay.style.display = 'none'; }

  mount(root, {
    sessionId: id,
    setMode,
    destroy() {
      gone = closed = true;
      files.destroy();
      clearInterval(pingTimer); clearTimeout(pongTimer); clearTimeout(retryTimer); clearInterval(listTimer);
      if (ws) ws.close();
      if (ro) ro.disconnect();
      window.visualViewport?.removeEventListener('resize', onViewport);
      window.visualViewport?.removeEventListener('scroll', onViewport);
      document.removeEventListener('visibilitychange', onVisible);
      document.title = 'Cotta';
      if (term) term.dispose();
    },
  });
  setMode(mode);

  // Keep the terminal above the on-screen keyboard.
  function onViewport() {
    const vv = window.visualViewport;
    root.style.bottom = 'auto';
    root.style.top = vv.offsetTop + 'px';
    root.style.height = vv.height + 'px';
  }
  if (window.visualViewport && coarse) {
    window.visualViewport.addEventListener('resize', onViewport);
    window.visualViewport.addEventListener('scroll', onViewport);
    onViewport();
  }

  // xterm measures its font when opened, so the web font must be ready.
  await Promise.race([document.fonts.load('14px "JetBrains Mono"'), new Promise((r) => setTimeout(r, 1500))]);
  if (gone) return;
  term = new Terminal({ fontFamily: '"JetBrains Mono", ui-monospace, Menlo, Consolas, monospace', fontSize: coarse ? 13 : 14, lineHeight: 1.2, theme: THEME, cursorBlink: true, scrollback: 10000 });
  fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.loadAddon(new WebLinksAddon.WebLinksAddon());
  term.open(termEl);
  if (mode === 'terminal') fit.fit();
  paintCmds();

  // Pasting straight into the terminal (Ctrl+V, right-click, middle-click)
  // is diverted to the review dialog instead of being typed blind.
  termEl.addEventListener('paste', (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    sendDialog({ title: 'Paste into session', text: ev.clipboardData?.getData('text/plain') || '', enter: false });
  }, true);

  function send(bytes) { if (ws && ws.readyState === WebSocket.OPEN) ws.send(bytes); }
  function sendJSON(obj) { if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj)); }
  const sendSize = () => sendJSON({ type: 'resize', cols: term.cols, rows: term.rows });

  term.onData((d) => {
    if (ctrl) {
      setCtrl(false);
      if (d.length === 1) {
        const c = d.toUpperCase().charCodeAt(0);
        if (c >= 64 && c <= 95) d = String.fromCharCode(c - 64);
        else if (d === ' ') d = '\x00';
      }
    }
    send(enc.encode(d));
  });
  term.onBinary((d) => send(Uint8Array.from(d, (ch) => ch.charCodeAt(0))));
  term.onResize(sendSize);
  ro = new ResizeObserver(debounce(() => { if (!gone && mode === 'terminal') fit.fit(); }, 60));
  ro.observe(termEl);

  function open() {
    if (closed) return;
    setStatus(false, attempt ? 'Reconnecting…' : 'Connecting…');
    let fresh = true; // the server replays scrollback first, so start from a clean screen
    const sock = ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/sessions/${id}/ws`);
    sock.binaryType = 'arraybuffer';
    sock.onmessage = (ev) => {
      if (fresh) { term.reset(); fresh = false; }
      if (typeof ev.data !== 'string') { term.write(new Uint8Array(ev.data)); return; }
      const msg = JSON.parse(ev.data);
      if (msg.type === 'ready') {
        attempt = 0;
        hideOverlay();
        setStatus(true, msg.latencyMs ? `Connected · ${msg.latencyMs} ms` : 'Connected');
        if (mode === 'terminal') { fit.fit(); term.focus(); }
        sendSize();
        clearInterval(pingTimer);
        pingTimer = setInterval(() => {
          sendJSON({ type: 'ping' });
          clearTimeout(pongTimer);
          pongTimer = setTimeout(() => sock.close(), 8000); // no answer: treat the link as dead
        }, 15000);
      } else if (msg.type === 'pong') {
        clearTimeout(pongTimer);
        setStatus(true, `Connected · ${msg.latencyMs} ms`);
        devices.style.display = msg.attached > 1 ? '' : 'none';
        devices.textContent = `Open on ${msg.attached} devices`;
      }
    };
    sock.onclose = (ev) => {
      clearInterval(pingTimer); clearTimeout(pongTimer);
      if (closed || sock !== ws) return;
      if (ev.code === CLOSE_ENDED) return ended('The shell exited or the connection to the server was lost.');
      retry();
    };
  }

  function retry() {
    if (closed) return;
    attempt++;
    setStatus(false, 'Reconnecting…');
    showOverlay('Reconnecting…', h('small', {}, 'Your session is still running on your Cotta server.'));
    clearTimeout(retryTimer);
    retryTimer = setTimeout(async () => {
      if (closed) return;
      try {
        const list = await api('GET', '/api/sessions'); // a 401 here sends us to the unlock screen
        if (closed) return;
        if (!list.some((s) => s.id === id)) return ended('It is no longer running on your Cotta server.');
        open();
      } catch (e) {
        if (e.status !== 401) retry();
      }
    }, Math.min(5000, 250 * 2 ** attempt));
  }

  function ended(why) {
    closed = true;
    setStatus(false, 'Ended');
    showOverlay('Session ended', h('small', {}, why), h('a', { class: 'btn primary', href: '#/' }, 'Back to servers'));
  }

  // Coming back to the tab (or unlocking the phone) should reattach at once.
  function onVisible() {
    if (document.visibilityState === 'visible' && !closed && ws && ws.readyState > WebSocket.OPEN) {
      attempt = 0;
      retry();
    }
  }
  document.addEventListener('visibilitychange', onVisible);

  async function refreshList() {
    let list;
    try { list = await api('GET', '/api/sessions'); } catch { return false; }
    if (gone) return false;
    state.sessions = list;
    const me = list.find((s) => s.id === id);
    if (me) {
      title.textContent = me.name;
      addr.textContent = me.addr;
      document.title = `${me.name} — Cotta`;
      if (hostId == null) { hostId = me.hostId; loadCmds(); }
      if (!noted && !createdHere.has(id)) {
        noted = true;
        note.replaceChildren(h('span', {}, `Picked up where you left off — this session has been running ${runningFor(me.startedAt)}.`),
          h('button', { type: 'button', onclick: () => { note.style.display = 'none'; } }, 'Dismiss'));
        note.style.display = '';
      }
    }
    tabs.replaceChildren(
      h('a', { class: 'btn ghost icon-only', href: '#/', 'aria-label': 'All servers' }, icon('grid')),
      ...list.map((s) => h('a', { class: 'tab', role: 'tab', href: '#/s/' + s.id, 'aria-current': s.id === id ? 'page' : null, 'aria-selected': String(s.id === id) }, h('span', { class: 'dot' }), s.name)),
      h('a', { class: 'btn ghost icon-only', href: '#/', 'aria-label': 'New session' }, icon('plus')));
    return !!me;
  }
  listTimer = setInterval(refreshList, 5000);

  if (await refreshList()) open();
  else if (!gone) ended('It is no longer running on your Cotta server.');
}

boot();
