/**
 * Decentralized VPN — Windows desktop UI (Tauri 2 host).
 * Vanilla JS, single file, no build step, no frameworks, no external requests.
 *
 * ---------------------------------------------------------------------------
 * BACKEND CONTRACT (Tauri commands, implemented by the Rust desktop team).
 * Every call goes through `window.__TAURI__.core.invoke(cmd, args)` with the
 * SNAKE_CASE argument keys below. Successful results arrive as parsed JS
 * objects; failed calls REJECT with a STRING that is the JSON serialization
 * of shared/src/error.rs `DvpnError { kind, message, retryable, ... }`.
 *
 *   invoke('cmd_get_settings')                          -> { core_host, core_port, ca_path, device_cert_path, device_key_path, theme }
 *   invoke('cmd_save_settings',        { settings })    -> { saved: true }
 *   invoke('cmd_test_connection',      { settings })    -> { ok, core_state, network, error }
 *   invoke('cmd_get_status')                            -> StatusSnapshot
 *   invoke('cmd_get_connection')                        -> ConnectionView | null
 *   invoke('cmd_connect',              { node })        -> SessionInfo          (node: string | null)
 *   invoke('cmd_disconnect')                            -> { kill_switch_released, dns_reverted }
 *   invoke('cmd_reconnect')                             -> SessionInfo
 *   invoke('cmd_list_nodes',           { limit, country, protocol }) -> NodeEntry[]
 *   invoke('cmd_get_node',             { address })     -> NodeEntry | null
 *   invoke('cmd_inspect_node',         { address })     -> { node, reachable, signed_metadata_valid, detail }
 *   invoke('cmd_list_sessions')                         -> SessionInfo[]
 *   invoke('cmd_wallet_status')                         -> WalletStatusInfo
 *   invoke('cmd_balances')                              -> BalanceInfo
 *   invoke('cmd_list_transactions',    { limit })       -> TransactionInfo[]
 *   invoke('cmd_rpc_status')                            -> RpcStatusInfo
 *   invoke('cmd_set_network',          { network, confirm }) -> { network }
 *   invoke('cmd_list_devices')                          -> DeviceInfo[]
 *   invoke('cmd_revoke_device',        { device_id })   -> String
 *   invoke('cmd_get_config')                            -> { toml }
 *   invoke('cmd_get_diagnostics')                       -> DiagnosticsReport
 *
 * State strings (shared/src/states.rs) are displayed VERBATIM in chips:
 * CORE_READY, CORE_OFFLINE, … CONNECTED, CONNECTED_VERIFYING, DISCONNECTED,
 * FAILED, AUTHENTICATION_FAILED, … Never paint an optimistic state: every
 * rendered state comes from the backend response.
 *
 * ---------------------------------------------------------------------------
 * POLLING POLICY (deliberate choice):
 *  - One 3 s loop lives for the whole app lifetime (self-re-arming setTimeout
 *    chain with an in-flight guard, so ticks never overlap).
 *  - The loop only issues cmd_get_status + cmd_get_connection when the
 *    document is visible AND the Dashboard tab is active. On hidden tabs it
 *    skips the tick entirely — "paused" means zero backend traffic, which
 *    keeps the mTLS API and the rate limiter free.
 *  - Other tabs do NOT poll: Nodes/Wallet/Sessions/Devices are push-less
 *    lists where 3 s polling would hammer the API for no benefit; each one
 *    fetches on tab entry and via its own Refresh button. On every tab entry
 *    we additionally fire ONE cheap cmd_get_status so the header network
 *    badge + core-state chip stay truthful without polling.
 *  - Mutating actions (connect/disconnect/reconnect/set_network) trigger an
 *    immediate refresh instead of waiting for the next tick.
 *  - `visibilitychange` triggers an immediate catch-up refresh.
 * ---------------------------------------------------------------------------
 */

(() => {
'use strict';

/* =========================================================================
 * 1. Tiny DOM helpers (safe element construction, no innerHTML for data)
 * ========================================================================= */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

/**
 * Create an element. Props: class/text/dataset/onclick/oninput/… or any
 * attribute (value false/null/undefined => skipped, true => bare attribute).
 * Children may be nodes, strings, numbers, or nested arrays.
 */
function el(tag, props = null, ...kids) {
  const node = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key === 'dataset') Object.assign(node.dataset, value);
      else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2), value);
      else if (value === true) node.setAttribute(key, '');
      else node.setAttribute(key, value);
    }
  }
  for (const kid of kids.flat(4)) {
    if (kid === null || kid === undefined || kid === false) continue;
    node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return node;
}

/** Replace a container's children in one call. */
function fill(container, ...kids) {
  container.replaceChildren(...kids.flat(4).filter((k) => k !== null && k !== undefined && k !== false));
}

/** Key/value row for the <dl class="kv"> lists. value: string|number|Node. */
function kv(label, value, opts = {}) {
  let dd;
  if (value && value.nodeType) {
    dd = el('dd', { class: opts.mono ? 'mono' : null }, value);
  } else {
    const text = (value === null || value === undefined || value === '') ? '—' : String(value);
    const classes = ['mono', opts.breakAll ? 'break-all' : null].filter(Boolean).join(' ') || null;
    const props = { class: classes };
    if (opts.title !== undefined && opts.title !== null) props.title = String(opts.title);
    dd = el('dd', props, text);
  }
  return el('div', { class: 'kv-row' }, el('dt', { text: label }), dd);
}

/** Status chip with the EXACT state string (never reworded). */
function chip(text, toneName) {
  return el('span', { class: `chip chip-${toneName}`, title: String(text) }, String(text));
}

/* =========================================================================
 * 2. Formatting helpers (bytes, base units, timestamps, ages)
 *    Rules: null/undefined/NaN => "—" (never fabricated numbers).
 * ========================================================================= */

function fmtBytes(value) {
  if (value === null || value === undefined) return '—';
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let v = n / 1024, unit = 0;
  while (v >= 1024 && unit < units.length - 1) { v /= 1024; unit++; }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[unit]}`;
}

/** Base units (9 decimals default) -> token string with full precision. */
function fmtTokens(baseUnits, decimals = 9) {
  if (baseUnits === null || baseUnits === undefined) return '—';
  const n = Number(baseUnits);
  if (!Number.isFinite(n) || n < 0) return '—';
  const d = Number(decimals) > 0 ? Number(decimals) : 9;
  return (n / 10 ** d).toFixed(d);
}

/** Like fmtTokens but with trailing zeros trimmed (readable tables/prices). */
function fmtTokensShort(baseUnits, decimals = 9) {
  const full = fmtTokens(baseUnits, decimals);
  if (full === '—') return full;
  const trimmed = full.replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '');
  return trimmed === '' ? '0' : trimmed;
}

/** SOL: lamports / 1e9, always 9 decimals (explicit product requirement). */
const fmtSol = (lamports) => fmtTokens(lamports, 9);

/** Unix seconds -> local time string. */
function fmtTime(unixSeconds) {
  if (unixSeconds === null || unixSeconds === undefined) return '—';
  const d = new Date(Number(unixSeconds) * 1000);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

/** Uptime seconds -> "3d 4h" / "2h 07m" / "45s". */
function fmtUptime(seconds) {
  if (seconds === null || seconds === undefined) return '—';
  let s = Number(seconds);
  if (!Number.isFinite(s) || s < 0) return '—';
  const d = Math.floor(s / 86400); s -= d * 86400;
  const h = Math.floor(s / 3600); s -= h * 3600;
  const m = Math.floor(s / 60); s -= m * 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m`;
  if (m > 0) return `${m}m ${Math.floor(s)}s`;
  return `${Math.floor(s)}s`;
}

/** Age since a unix timestamp -> "12s ago" (clamped at 0, future => "just now"). */
function fmtAge(unixSeconds) {
  if (unixSeconds === null || unixSeconds === undefined) return '—';
  const age = Math.floor(Date.now() / 1000 - Number(unixSeconds));
  if (!Number.isFinite(age)) return '—';
  if (age < 0) return 'just now';
  if (age < 60) return `${age}s ago`;
  if (age < 3600) return `${Math.floor(age / 60)}m ${age % 60}s ago`;
  if (age < 86400) return `${Math.floor(age / 3600)}h ${Math.floor((age % 3600) / 60)}m ago`;
  return `${Math.floor(age / 86400)}d ago`;
}

/** 2-letter country code -> regional-indicator flag emoji (unknown => 🏳️). */
function flagEmoji(countryCode) {
  const cc = typeof countryCode === 'string' ? countryCode.toUpperCase() : '';
  if (!/^[A-Z]{2}$/.test(cc)) return '🏳️';
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

/** Truncate long hashes: "AbC12345…x9Zz" (full value goes into the title). */
function trunc(value, head = 10, tail = 6) {
  const s = String(value ?? '');
  if (!s) return '—';
  return s.length <= head + tail + 1 ? s : `${s.slice(0, head)}…${s.slice(-tail)}`;
}

/** Mono span with ellipsis + full text in the title tooltip. */
function monoTrunc(value, maxWidth) {
  const s = String(value ?? '');
  const props = { class: 'mono truncate', title: s || undefined };
  if (maxWidth) props.style = `max-width:${maxWidth}`;
  return el('span', props, s || '—');
}

/* =========================================================================
 * 3. Tauri invoke wrapper + error normalization + toast area
 * ========================================================================= */

/**
 * Normalize any rejection into a DvpnError-shaped object
 * { kind, message, retryable }. The contract says rejections are STRINGS of
 * JSON { kind, message, retryable, ... }; we also tolerate raw strings and
 * (defensively) already-parsed objects.
 */
function normalizeError(rejection) {
  let parsed = null;
  if (typeof rejection === 'string') {
    try { parsed = JSON.parse(rejection); } catch { /* raw text */ }
  } else if (rejection && typeof rejection === 'object') {
    parsed = rejection;
  }
  if (parsed && typeof parsed.message === 'string') {
    return {
      kind: parsed.kind !== undefined && parsed.kind !== null ? String(parsed.kind) : 'internal',
      message: parsed.message,
      retryable: Boolean(parsed.retryable),
    };
  }
  const raw = typeof rejection === 'string'
    ? rejection
    : (rejection && typeof rejection.message === 'string' ? rejection.message : String(rejection));
  return { kind: 'internal', message: raw || 'Unknown error', retryable: false };
}

function tauriInvoke(cmd, args) {
  const tauri = window.__TAURI__;
  if (!tauri || !tauri.core || typeof tauri.core.invoke !== 'function') {
    // Not fatal: the UI still renders, every card shows this error inline.
    return Promise.reject(normalizeError(
      'UI is not running inside the Tauri host (window.__TAURI__.core.invoke unavailable).'));
  }
  return tauri.core.invoke(cmd, args);
}

/**
 * Invoke a Tauri command. Rejects with the normalized error.
 * opts.silent = true  => no toast (caller renders the error inline; used by
 * the 3 s poller so an offline core cannot spam the toast list).
 */
async function invoke(cmd, args = {}, opts = {}) {
  try {
    return await tauriInvoke(cmd, args);
  } catch (rejection) {
    const err = normalizeError(rejection);
    if (!opts.silent) toastError(err);
    throw err;
  }
}

/* ---- toast area: errors PERSIST in a list with dismiss; successes fade ---- */
const MAX_TOASTS = 5;

function toastError(err) {
  const dismiss = el('button', {
    class: 'toast-dismiss', 'aria-label': 'Dismiss notification', onclick: (e) => e.target.closest('.toast').remove(),
  }, '×');
  const head = el('div', { class: 'toast-head' }, chip(err.kind, 'danger'), dismiss);
  const node = el('div', { class: 'toast toast-error' }, head, el('div', { class: 'toast-msg' }, err.message));
  addToastNode(node);
}

function toastSuccess(message) {
  const node = el('div', { class: 'toast toast-success' }, el('div', { class: 'toast-msg' }, message));
  addToastNode(node);
  setTimeout(() => node.remove(), 4000); // successes are minimal / transient
}

function addToastNode(node) {
  const area = $('#toasts');
  area.append(node);
  while (area.children.length > MAX_TOASTS) area.firstElementChild.remove(); // cap the list
}

/* ---- card-level inline errors (red border + message inside the card) ---- */
function setCardError(card, err) {
  if (!card) return;
  card.classList.add('has-error');
  const box = card.querySelector('.card-error');
  if (box) {
    box.hidden = false;
    box.textContent = err ? `[${err.kind}] ${err.message}` : '';
  }
}

function clearCardError(card) {
  if (!card) return;
  card.classList.remove('has-error');
  const box = card.querySelector('.card-error');
  if (box) { box.hidden = true; box.textContent = ''; }
}

/* =========================================================================
 * 4. State chips tone mapping (EXACT state strings -> color tone)
 *    ok green, warn amber, danger red, muted gray. Unknown => warn.
 * ========================================================================= */

const STATE_TONES = {
  // CoreState
  CORE_READY: 'ok', CORE_STARTING: 'warn', CORE_OFFLINE: 'muted',
  CORE_DEGRADED: 'warn', CORE_UNAVAILABLE: 'danger',
  // VpnState
  DISCONNECTED: 'muted', CONNECTING: 'warn', CONNECTED_VERIFYING: 'warn',
  CONNECTED: 'ok', RECONNECTING: 'warn', DISCONNECTING: 'warn', FAILED: 'danger',
  // AuthState
  NOT_REGISTERED: 'muted', PENDING_APPROVAL: 'warn', AUTHENTICATED: 'ok', REVOKED: 'danger',
  // OperationalState failure set
  AUTHENTICATION_FAILED: 'danger', SENTINEL_UNAVAILABLE: 'danger', NODE_UNAVAILABLE: 'danger',
  SESSION_EXPIRED: 'danger', TUNNEL_FAILED: 'danger', NETWORK_UNAVAILABLE: 'danger',
};
const tone = (stateStr) => STATE_TONES[String(stateStr)] || 'warn';

const BUSY_VPN_STATES = ['CONNECTING', 'DISCONNECTING', 'RECONNECTING'];

/* =========================================================================
 * 5. App state + polling loop
 * ========================================================================= */

const POLL_MS = 3000;

const state = {
  tab: 'dashboard',
  status: null,          // StatusSnapshot (last successful cmd_get_status)
  statusError: null,     // normalized error of the last failed cmd_get_status
  connection: null,      // ConnectionView | null (last cmd_get_connection)
  connectionError: null, // normalized error of the last failed cmd_get_connection
  nodesForSelect: [],    // NodeEntry[] backing the Dashboard node dropdown
  selectNodesLoaded: false,
  settingsSnapshot: null, // last cmd_get_settings result (for theme persist)
};

let pollTimer = null;
let pollInFlight = false;

/** VPN state string: ConnectionView.vpn_state wins, StatusSnapshot as fallback. */
function currentVpnState() {
  const conn = state.connection;
  if (conn && typeof conn.vpn_state === 'string' && conn.vpn_state) return conn.vpn_state;
  if (state.status && state.status.vpn_state) return String(state.status.vpn_state);
  return '';
}

function startPolling() {
  if (pollTimer) clearTimeout(pollTimer);
  const tick = async () => {
    // Pause condition: hidden document or a non-Dashboard tab => NO backend
    // traffic on this tick (the loop itself stays alive and cheap).
    if (document.visibilityState === 'visible' && state.tab === 'dashboard' && !pollInFlight) {
      pollInFlight = true;
      try { await refreshStatusAndConnection(); } finally { pollInFlight = false; }
    }
    pollTimer = setTimeout(tick, POLL_MS);
  };
  pollTimer = setTimeout(tick, 0);
}

/** Immediate refresh of status + connection (used after actions, on focus). */
async function pollNow() {
  await refreshStatusAndConnection();
}

async function refreshStatusAndConnection() {
  const [statusRes, connRes] = await Promise.allSettled([
    invoke('cmd_get_status', {}, { silent: true }),
    invoke('cmd_get_connection', {}, { silent: true }),
  ]);
  if (statusRes.status === 'fulfilled') { state.status = statusRes.value; state.statusError = null; }
  else state.statusError = normalizeError(statusRes.reason);
  if (connRes.status === 'fulfilled') { state.connection = connRes.value; state.connectionError = null; }
  else state.connectionError = normalizeError(connRes.reason);
  renderDashboard();
}

/** One-shot status fetch (non-Dashboard tab entry) to keep the header true. */
async function refreshStatusOnly() {
  try {
    state.status = await invoke('cmd_get_status', {}, { silent: true });
    state.statusError = null;
  } catch (e) {
    state.statusError = normalizeError(e);
  }
  renderHeader();
  renderFooter();
}

/* =========================================================================
 * 6. Header / footer rendering
 * ========================================================================= */

function renderHeader() {
  const badge = $('#network-badge');
  const net = state.status?.network;
  if (net === 'devnet' || net === 'mainnet') {
    badge.textContent = net.toUpperCase();
    badge.className = `net-badge net-${net}`;
    badge.title = `Network environment: ${net}`;
  } else {
    badge.textContent = '—';
    badge.className = 'net-badge net-unknown';
    badge.title = 'Network environment unknown';
  }
  const core = $('#core-state-chip');
  const coreState = state.status?.core_state;
  core.textContent = coreState ? String(coreState) : '—';
  core.className = `chip chip-${tone(coreState)}`;
  core.title = `Linux core state: ${coreState ?? 'unknown'}`;
  renderNetworkCurrent(); // Settings "Network environment" card mirrors the badge
}

function renderFooter() {
  const vpnChipEl = $('#footer-vpn-chip');
  const vpn = currentVpnState() || '—';
  vpnChipEl.textContent = vpn;
  vpnChipEl.className = `chip chip-${tone(vpn === '—' ? null : vpn)}`;
  const msgEl = $('#footer-message');
  msgEl.classList.remove('footer-error');
  const err = state.statusError || state.connectionError;
  if (err) {
    msgEl.textContent = `[${err.kind}] ${err.message}`;
    msgEl.classList.add('footer-error');
  } else if (state.status) {
    const s = state.status;
    if (s.error_code) msgEl.textContent = `[${s.error_code}] ${s.message || ''}`.trim();
    else if (s.message) msgEl.textContent = s.message;
    else msgEl.textContent = `uptime ${fmtUptime(s.uptime_seconds)} · ${fmtTime(s.timestamp_unix)}`;
  } else {
    msgEl.textContent = 'Loading…';
  }
}

/* =========================================================================
 * 7. Dashboard
 * ========================================================================= */

function renderDashboard() {
  renderHeader();
  renderFooter();

  const s = state.status;
  const conn = state.connection;

  /* --- big state card --- */
  const stateCard = $('#card-state');
  const vpn = currentVpnState() || '—';
  const big = $('#dash-vpn-state');
  big.textContent = vpn;                                    // EXACT backend string
  big.className = `big-state tone-${tone(vpn === '—' ? null : vpn)}`;
  if (state.statusError) setCardError(stateCard, state.statusError);
  else clearCardError(stateCard);

  fill($('#dash-chip-row'),
    s ? chip(s.operational_state, tone(s.operational_state)) : null,
    s ? chip(s.auth_state, tone(s.auth_state)) : null,
    s ? chip(`uptime ${fmtUptime(s.uptime_seconds)}`, 'muted') : null,
  );
  $('#dash-message').textContent = (s && s.message) ? String(s.message) : '';

  /* --- session / tunnel / traffic cards --- */
  const cards = [$('#card-session'), $('#card-tunnel'), $('#card-traffic')];
  if (state.connectionError) {
    for (const c of cards) setCardError(c, state.connectionError);
    fill($('#dash-session-body'));
    fill($('#dash-tunnel-body'));
    fill($('#dash-traffic-body'));
  } else {
    for (const c of cards) clearCardError(c);
    renderSessionBody($('#dash-session-body'), conn?.session ?? null, conn?.node ?? null);
    renderTunnelBody($('#dash-tunnel-body'), conn?.tunnel ?? null);
    renderTrafficBody($('#dash-traffic-body'), conn?.traffic ?? null, !conn);
  }

  /* --- connect controls --- */
  renderControls();
}

function renderControls() {
  const vpn = currentVpnState();
  const busy = BUSY_VPN_STATES.includes(vpn);
  $('#btn-connect').disabled = busy;
  $('#btn-reconnect').disabled = busy;
  $('#btn-disconnect').disabled = busy;

  const auth = state.status?.auth_state;
  const hint = $('#dash-controls-hint');
  if (busy) hint.textContent = `Operation in progress (${vpn})…`;
  else if (auth && auth !== 'AUTHENTICATED') {
    hint.textContent = `Device identity is ${auth}. Register or approve the device before connecting (see Settings).`;
  } else hint.textContent = '';
}

/* --- session card body (shared with the Sessions tab) --- */
function renderSessionBody(container, session, node) {
  if (!session) {
    fill(container, el('p', { class: 'empty' }, 'No active session.'));
    return;
  }
  fill(container, el('dl', { class: 'kv' },
    kv('Node', monoTrunc(session.node), { title: String(session.node ?? '') }),
    kv('Moniker', node?.moniker ? String(node.moniker) : null),
    kv('Service', session.service ? String(session.service) : null),
    kv('Started', fmtTime(session.started_at)),
    kv('Received', fmtBytes(session.usage?.rx_bytes)),
    kv('Transmitted', fmtBytes(session.usage?.tx_bytes)),
    kv('Spent', `${fmtTokensShort(session.spent)} DVPN`, { title: `${session.spent ?? 0} base units` }),
  ));
}

/* --- tunnel card body --- */
function renderTunnelBody(container, tunnel) {
  if (!tunnel) {
    fill(container, el('p', { class: 'empty' }, 'No tunnel (disconnected).'));
    return;
  }
  const verified = tunnel.data_plane_verified === true;
  fill(container, el('dl', { class: 'kv' },
    kv('Interface', tunnel.interface ? String(tunnel.interface) : null, { mono: true }),
    kv('Transport', tunnel.transport ? String(tunnel.transport) : null),
    kv('Endpoint', tunnel.endpoint ? monoTrunc(tunnel.endpoint, '100%') : null, { title: String(tunnel.endpoint ?? '') }),
    kv('Handshake', fmtAge(tunnel.handshake_latest_unix), { title: tunnel.handshake_latest_unix ? `${fmtTime(tunnel.handshake_latest_unix)} (local)` : undefined }),
    kv('Data plane', verified ? chip('data_plane_verified', 'ok') : chip('NOT VERIFIED', 'muted')),
    kv('Public IP', tunnel.public_ip ? monoTrunc(tunnel.public_ip) : null),
  ));
}

/* --- traffic card body --- */
function renderTrafficBody(container, traffic, noConnection) {
  if (!traffic && noConnection) {
    fill(container, el('p', { class: 'empty' }, 'No traffic data (disconnected).'));
    return;
  }
  if (!traffic) {
    fill(container, el('p', { class: 'empty' }, 'No traffic data.'));
    return;
  }
  fill(container, el('dl', { class: 'kv' },
    kv('Received', fmtBytes(traffic.rx_bytes)),
    kv('Transmitted', fmtBytes(traffic.tx_bytes)),
    kv('Since', fmtTime(traffic.since)),
  ));
}

/* --- Dashboard node dropdown (loaded once, limit 50, silent) --- */
function renderNodeSelect() {
  const select = $('#dash-node-select');
  const previous = select.value;
  const options = [el('option', { value: '', text: 'Automatic (core picks a node)' })];
  for (const n of state.nodesForSelect) {
    const label = n.address
      ? `${n.moniker ? `${n.moniker} · ` : ''}${trunc(n.address, 8, 4)}${n.country ? ` · ${String(n.country).toUpperCase()}` : ''}`
      : '(unnamed node)';
    options.push(el('option', { value: String(n.address), text: label }));
  }
  fill(select, ...options);
  select.value = [...select.options].some((o) => o.value === previous) ? previous : '';
}

async function loadNodesForSelect(force = false) {
  if (state.selectNodesLoaded && !force) return;
  try {
    const nodes = await invoke('cmd_list_nodes', { limit: 50, country: null, protocol: null }, { silent: true });
    state.nodesForSelect = Array.isArray(nodes) ? nodes : [];
    state.selectNodesLoaded = true;
    renderNodeSelect();
    $('#dash-node-hint').textContent = 'Automatic selection lets the Linux core pick a node.';
  } catch (err) {
    $('#dash-node-hint').textContent = `Node list unavailable: [${err.kind}] ${err.message}`;
  }
}

/* --- connect / disconnect / reconnect --- */

function selectedNode() {
  const value = $('#dash-node-select').value;
  return value ? value : null;
}

async function doConnect(nodeAddress) {
  if (BUSY_VPN_STATES.includes(currentVpnState())) return;
  const network = state.status?.network;
  if (network === 'mainnet') {
    // Explicit confirmation before any paid session on mainnet.
    const body = el('div', null,
      el('p', null, 'You are about to establish a paid session on Solana mainnet. Continue?'),
      nodeAddress ? el('p', { class: 'mono' }, `Node: ${nodeAddress}`) : null,
    );
    const ok = await confirmModal({
      title: 'Confirm mainnet session',
      body,
      confirmText: 'Connect',
      danger: false,
    });
    if (!ok) return;
  }
  // Disable buttons only for the duration of the in-flight call; the DISPLAYED
  // vpn state always comes from the backend (no optimistic "Connecting" chip).
  $('#btn-connect').disabled = true;
  $('#btn-reconnect').disabled = true;
  $('#btn-disconnect').disabled = true;
  try {
    const session = await invoke('cmd_connect', { node: nodeAddress ?? null });
    toastSuccess(session?.id ? `Session ${trunc(session.id, 8, 4)} accepted` : 'Connect accepted');
  } catch { /* already toasted by invoke() */ }
  finally {
    renderControls();
    pollNow(); // immediate feedback, don't wait for the next 3 s tick
  }
}

async function doDisconnect() {
  if (BUSY_VPN_STATES.includes(currentVpnState())) return;
  $('#btn-connect').disabled = true;
  $('#btn-reconnect').disabled = true;
  $('#btn-disconnect').disabled = true;
  try {
    const r = await invoke('cmd_disconnect');
    toastSuccess(`Disconnected — kill switch released: ${r?.kill_switch_released ? 'yes' : 'no'}, DNS reverted: ${r?.dns_reverted ? 'yes' : 'no'}`);
  } catch { /* toasted */ }
  finally {
    renderControls();
    pollNow();
  }
}

async function doReconnect() {
  if (BUSY_VPN_STATES.includes(currentVpnState())) return;
  $('#btn-connect').disabled = true;
  $('#btn-reconnect').disabled = true;
  $('#btn-disconnect').disabled = true;
  try {
    const session = await invoke('cmd_reconnect');
    toastSuccess(session?.id ? `Reconnected — session ${trunc(session.id, 8, 4)}` : 'Reconnected');
  } catch { /* toasted */ }
  finally {
    renderControls();
    pollNow();
  }
}

/* =========================================================================
 * 8. Nodes tab (toolbar, table, inspect drawer)
 * ========================================================================= */

async function loadNodes() {
  const card = $('#nodes-card');
  const tbody = $('#nodes-tbody');
  clearCardError(card);
  fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '8' }, 'Loading…')));
  const limit = Number($('#nodes-limit').value) || 20;
  const countryRaw = $('#nodes-country').value.trim().toUpperCase();
  const country = /^[A-Z]{2}$/.test(countryRaw) ? countryRaw : null;
  const protocol = $('#nodes-protocol').value || null;
  try {
    const nodes = await invoke('cmd_list_nodes', { limit, country, protocol });
    const list = Array.isArray(nodes) ? nodes : [];
    $('#nodes-count').textContent = `${list.length} node${list.length === 1 ? '' : 's'}`;
    renderNodesTable(list);
  } catch (err) {
    $('#nodes-count').textContent = '';
    fill(tbody);
    setCardError(card, err);
  }
}

function renderNodesTable(nodes) {
  const tbody = $('#nodes-tbody');
  if (!nodes.length) {
    fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '8' }, 'No nodes matched. Adjust the filters and Apply again.')));
    return;
  }
  fill(tbody, ...nodes.map((n) => {
    const address = String(n.address ?? '');
    const price = (base) => fmtTokensShort(base);
    const row = el('tr', {
      'data-clickable': '1',
      tabindex: '0',
      title: `Inspect ${address}`,
      onclick: (e) => { if (!e.target.closest('button')) openNodeDrawer(address); },
      onkeydown: (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openNodeDrawer(address); }
      },
    },
      el('td', null, monoTrunc(address)),
      el('td', null, el('span', { class: 'country' },
        el('span', { class: 'flag', 'aria-hidden': 'true' }, flagEmoji(n.country)),
        String(n.country ?? '—').toUpperCase())),
      el('td', null, chip(n.live ? 'LIVE' : 'OFFLINE', n.live ? 'ok' : 'muted')),
      el('td', null, el('span', { class: 'protocol-chips' },
        (Array.isArray(n.protocols) && n.protocols.length
          ? n.protocols.map((p) => chip(String(p), 'muted'))
          : [el('span', { class: 'empty' }, '—')]))),
      el('td', { class: 'mono', title: `${n.prices?.price_per_gb_base_units ?? 0} base units` }, price(n.prices?.price_per_gb_base_units)),
      el('td', { class: 'mono', title: `${n.prices?.price_per_hour_base_units ?? 0} base units` }, price(n.prices?.price_per_hour_base_units)),
      el('td', { class: 'mono' }, n.latency_ms !== null && n.latency_ms !== undefined ? `${n.latency_ms} ms` : '—'),
      el('td', { class: 'td-actions' },
        el('button', { class: 'btn btn-ghost btn-small', onclick: () => openNodeDrawer(address) }, 'Details')),
    );
    return row;
  }));
}

/* --- node detail drawer (cmd_inspect_node) --- */

async function openNodeDrawer(address) {
  const addr = String(address ?? '');
  if (!addr) {
    openDrawer('Node details', el('p', { class: 'empty' }, 'Node has no on-chain address.'));
    return;
  }
  openDrawer('Node details', el('p', { class: 'empty' }, `Inspecting ${trunc(addr, 10, 6)}…`));
  let inspection = null;
  let inspectError = null;
  try {
    inspection = await invoke('cmd_inspect_node', { address: addr }, { silent: true });
  } catch (err) {
    inspectError = err;
  }
  renderNodeDrawer(addr, inspection, inspectError);
}

function renderNodeDrawer(address, inspection, inspectError) {
  const n = inspection?.node;
  const body = el('div');

  if (inspectError) {
    body.append(el('div', { class: 'drawer-section' },
      el('h3', null, 'Inspection failed'),
      el('p', { class: 'drawer-detail mono' }, `[${inspectError.kind}] ${inspectError.message}`)));
  }

  if (n) {
    body.append(el('div', { class: 'drawer-section' },
      el('h3', null, 'Registry entry'),
      el('dl', { class: 'kv' },
        kv('Address', monoTrunc(address), { title: address }),
        kv('Moniker', n.moniker ? String(n.moniker) : null),
        kv('ID', n.id ? String(n.id) : null),
        kv('Owner', monoTrunc(n.owner), { title: String(n.owner ?? '') }),
        kv('Status', chip(String(n.status ?? '—'), n.status === 'Active' ? 'ok' : 'muted')),
        kv('Country', `${flagEmoji(n.country)} ${String(n.country ?? '—').toUpperCase()}`),
        kv('Endpoint', n.endpoint ? monoTrunc(n.endpoint, '100%') : null, { title: String(n.endpoint ?? '') }),
        kv('Live', chip(n.live ? 'LIVE' : 'OFFLINE', n.live ? 'ok' : 'muted')),
        kv('Protocols', (Array.isArray(n.protocols) && n.protocols.length) ? n.protocols.join(', ') : null),
        kv('Peers', n.peers ?? null),
        kv('Verified', n.verified === undefined || n.verified === null ? null : chip(n.verified ? 'VERIFIED' : 'UNVERIFIED', n.verified ? 'ok' : 'muted')),
        kv('Price / GB', fmtTokensShort(n.prices?.price_per_gb_base_units), { title: `${n.prices?.price_per_gb_base_units ?? 0} base units` }),
        kv('Price / hour', fmtTokensShort(n.prices?.price_per_hour_base_units), { title: `${n.prices?.price_per_hour_base_units ?? 0} base units` }),
        kv('Latency', n.latency_ms !== null && n.latency_ms !== undefined ? `${n.latency_ms} ms` : null),
      )));
  } else if (!inspectError) {
    body.append(el('p', { class: 'empty' }, 'Node not found.'));
  }

  if (inspection && !inspectError) {
    body.append(el('div', { class: 'drawer-section' },
      el('h3', null, 'Local probe'),
      el('dl', { class: 'kv' },
        kv('Reachable', chip(inspection.reachable ? 'REACHABLE' : 'UNREACHABLE', inspection.reachable ? 'ok' : 'danger')),
        kv('Signed metadata', chip(inspection.signed_metadata_valid ? 'VALID' : 'INVALID', inspection.signed_metadata_valid ? 'ok' : 'danger')),
        kv('Detail', inspection.detail ? String(inspection.detail) : null),
      )));
  }

  body.append(el('div', { class: 'btn-row' },
    el('button', {
      class: 'btn btn-primary',
      onclick: () => { closeDrawer(); doConnect(address); switchTab('dashboard'); },
    }, 'Connect to this node'),
  ));

  fill($('#drawer-body'), body);
}

/* =========================================================================
 * 9. Wallet tab
 * ========================================================================= */

async function loadWallet() {
  await Promise.all([loadBalances(), loadWalletStatus(), loadRpcStatus(), loadTransactions()]);
}

async function loadBalances() {
  const card = $('#card-balances');
  const body = $('#balances-body');
  clearCardError(card);
  fill(body, el('p', { class: 'empty' }, 'Loading…'));
  try {
    const bal = await invoke('cmd_balances', {}, { silent: true });
    const decimals = Number(bal?.dvpn_decimals) > 0 ? Number(bal.dvpn_decimals) : 9;
    fill(body, el('dl', { class: 'kv' },
      kv('Owner', bal?.owner ? el('span', { class: 'mono break-all' }, String(bal.owner)) : null, { title: String(bal?.owner ?? '') }),
      kv('SOL', el('span', null,
        el('span', { class: 'balance-value' }, fmtSol(bal?.sol_lamports)),
        el('span', { class: 'balance-unit' }, 'SOL')),
        { title: `${bal?.sol_lamports ?? 0} lamports` }),
      kv('dVPN tokens', el('span', null,
        el('span', { class: 'balance-value' }, fmtTokens(bal?.dvpn_base_units, decimals)),
        el('span', { class: 'balance-unit' }, 'DVPN')),
        { title: `${bal?.dvpn_base_units ?? 0} base units (${decimals} decimals)` }),
    ));
  } catch (err) {
    fill(body);
    setCardError(card, err);
  }
}

async function loadWalletStatus() {
  const card = $('#card-wallet-status');
  const body = $('#wallet-status-body');
  clearCardError(card);
  fill(body, el('p', { class: 'empty' }, 'Loading…'));
  try {
    const w = await invoke('cmd_wallet_status', {}, { silent: true });
    fill(body, el('dl', { class: 'kv' },
      kv('Initialized', chip(w?.initialized ? 'INITIALIZED' : 'NOT INITIALIZED', w?.initialized ? 'ok' : 'muted')),
      kv('Locked', chip(w?.locked ? 'LOCKED' : 'UNLOCKED', w?.locked ? 'warn' : 'ok')),
      kv('Owner', w?.owner_address ? monoTrunc(w.owner_address, '100%') : null, { title: String(w?.owner_address ?? '') }),
      kv('Token account', w?.token_account ? monoTrunc(w.token_account, '100%') : null, { title: String(w?.token_account ?? '') }),
      kv('Delegate approved', w?.delegate_approved_base_units !== null && w?.delegate_approved_base_units !== undefined
        ? `${fmtTokensShort(w.delegate_approved_base_units)} DVPN` : null,
        { title: `${w?.delegate_approved_base_units ?? 0} base units` }),
      kv('Network', w?.network ? chip(String(w.network).toUpperCase(), w.network === 'mainnet' ? 'ok' : 'warn') : null),
    ));
  } catch (err) {
    fill(body);
    setCardError(card, err);
  }
}

async function loadRpcStatus() {
  const card = $('#card-rpc');
  const body = $('#rpc-body');
  clearCardError(card);
  fill(body, el('p', { class: 'empty' }, 'Loading…'));
  try {
    const r = await invoke('cmd_rpc_status', {}, { silent: true });
    fill(body, el('dl', { class: 'kv' },
      kv('Endpoint', r?.endpoint ? monoTrunc(r.endpoint, '100%') : null, { title: String(r?.endpoint ?? '') }),
      kv('Healthy', chip(r?.healthy ? 'HEALTHY' : 'UNHEALTHY', r?.healthy ? 'ok' : 'danger')),
      kv('Slot', r?.slot ?? null),
      kv('Latency', r?.latency_ms !== null && r?.latency_ms !== undefined ? `${r.latency_ms} ms` : null),
      kv('Version', r?.version ? String(r.version) : null),
      kv('Network', r?.network ? chip(String(r.network).toUpperCase(), r.network === 'mainnet' ? 'ok' : 'warn') : null),
    ));
  } catch (err) {
    fill(body);
    setCardError(card, err);
  }
}

async function loadTransactions() {
  const card = $('#card-txs');
  const tbody = $('#tx-tbody');
  clearCardError(card);
  fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '4' }, 'Loading…')));
  try {
    const txs = await invoke('cmd_list_transactions', { limit: 25 }, { silent: true });
    const list = Array.isArray(txs) ? txs : [];
    if (!list.length) {
      fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '4' }, 'No transactions.')));
      return;
    }
    fill(tbody, ...list.map((t) => {
      const status = String(t.status ?? '—').toLowerCase();
      const txTone = (status === 'ok' || status === 'confirmed' || status === 'success') ? 'ok'
        : (status.includes('fail') || status.includes('error')) ? 'danger' : 'muted';
      const statusChip = chip(String(t.status ?? '—'), txTone);
      if (t.error) statusChip.title = String(t.error); // failure reason on hover
      return el('tr', null,
        el('td', null, el('span', { class: 'mono truncate', title: String(t.signature ?? '') }, trunc(t.signature, 10, 8))),
        el('td', null, fmtTime(t.block_time)),
        el('td', null, statusChip),
        el('td', { class: 'mono', title: `${t.fee_lamports ?? 0} lamports` }, fmtSol(t.fee_lamports)),
      );
    }));
  } catch (err) {
    fill(tbody);
    setCardError(card, err);
  }
}

/* =========================================================================
 * 10. Sessions tab (explicit Refresh button, NO polling)
 * ========================================================================= */

async function loadSessions() {
  const currentCard = $('#card-current-session');
  const body = $('#current-session-body');
  clearCardError(currentCard);
  fill(body, el('p', { class: 'empty' }, 'Loading…'));
  try {
    const conn = await invoke('cmd_get_connection', {}, { silent: true });
    state.connection = conn; // keep header/footer honest
    renderHeader();
    renderFooter();
    if (conn && conn.session) {
      renderSessionBody(body, conn.session, conn.node);
      const dl = body.querySelector('dl.kv');
      if (dl) dl.prepend(kv('VPN state', chip(conn.vpn_state || '—', tone(conn.vpn_state))));
    } else {
      fill(body,
        el('p', { class: 'empty' }, 'No active session.'),
        el('dl', { class: 'kv' }, kv('VPN state', chip(currentVpnState() || '—', tone(currentVpnState())))));
    }
  } catch (err) {
    fill(body);
    setCardError(currentCard, err);
  }

  const tableCard = $('#card-sessions-table');
  const tbody = $('#sessions-tbody');
  clearCardError(tableCard);
  fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '8' }, 'Loading…')));
  try {
    const sessions = await invoke('cmd_list_sessions', {}, { silent: true });
    renderSessionsTable(Array.isArray(sessions) ? sessions : []);
  } catch (err) {
    fill(tbody);
    setCardError(tableCard, err);
  }
}

function renderSessionsTable(sessions) {
  const tbody = $('#sessions-tbody');
  if (!sessions.length) {
    fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '8' }, 'No sessions recorded.')));
    return;
  }
  fill(tbody, ...sessions.map((s) => {
    const status = String(s.status ?? '—');
    const lower = status.toLowerCase();
    const t = lower.includes('active') ? 'ok'
      : (lower.includes('fail') || lower.includes('error')) ? 'danger' : 'muted';
    return el('tr', null,
      el('td', null, monoTrunc(s.id)),
      el('td', null, monoTrunc(s.node)),
      el('td', null, chip(status, t)),
      el('td', { class: 'mono' }, fmtBytes(s.usage?.rx_bytes)),
      el('td', { class: 'mono' }, fmtBytes(s.usage?.tx_bytes)),
      el('td', { class: 'mono', title: `${s.spent ?? 0} base units` }, fmtTokensShort(s.spent)),
      el('td', null, fmtTime(s.started_at)),
      el('td', null, fmtTime(s.ended_at)),
    );
  }));
}

/* =========================================================================
 * 11. Devices tab
 * ========================================================================= */

async function loadDevices() {
  const card = $('#card-devices');
  const tbody = $('#devices-tbody');
  clearCardError(card);
  fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '9' }, 'Loading…')));
  try {
    const devices = await invoke('cmd_list_devices', {}, { silent: true });
    renderDevicesTable(Array.isArray(devices) ? devices : []);
  } catch (err) {
    fill(tbody);
    setCardError(card, err);
  }
}

function renderDevicesTable(devices) {
  const tbody = $('#devices-tbody');
  if (!devices.length) {
    fill(tbody, el('tr', { class: 'empty-row' }, el('td', { colspan: '9' }, 'No devices registered.')));
    return;
  }
  fill(tbody, ...devices.map((d) => el('tr', null,
    el('td', null, monoTrunc(d.device_id)),
    el('td', null, d.common_name ? String(d.common_name) : '—'),
    el('td', null, el('span', { class: 'mono truncate', title: String(d.fingerprint ?? '') }, trunc(d.fingerprint, 12, 6))),
    el('td', null, d.os ? String(d.os) : '—'),
    el('td', null, d.hostname ? String(d.hostname) : '—'),
    el('td', null, chip(d.revoked ? 'REVOKED' : 'AUTHORIZED', d.revoked ? 'danger' : 'ok'),
      d.authorized_at ? el('span', { class: 'empty' }, ` (${fmtTime(d.authorized_at)})`) : null),
    el('td', null, fmtTime(d.last_seen)),
    el('td', { class: 'mono' }, String(d.active_sessions ?? 0)),
    el('td', { class: 'td-actions' },
      el('button', {
        class: 'btn btn-danger btn-small',
        disabled: d.revoked ? true : null,
        title: d.revoked ? 'Already revoked' : 'Revoke this device',
        onclick: () => revokeDevice(d),
      }, 'Revoke')),
  )));
}

async function revokeDevice(device) {
  const confirmed = await confirmModal({
    title: 'Revoke device',
    body: el('div', null,
      el('p', null, `Revoke device ${device.device_id} (${device.common_name || 'no common name'})?`),
      el('p', null, 'It will immediately lose access to the Linux core. This cannot be undone from this app.')),
    confirmText: 'Revoke',
    danger: true,
  });
  if (!confirmed) return;
  try {
    const result = await invoke('cmd_revoke_device', { device_id: String(device.device_id) });
    toastSuccess(typeof result === 'string' && result ? result : `Device ${device.device_id} revoked`);
    loadDevices();
  } catch { /* toasted by invoke() */ }
}

/* =========================================================================
 * 12. Settings tab (form, test connection, save, theme, network, config)
 * ========================================================================= */

const DEFAULT_HOSTS = ['127.0.0.1', 'localhost', ''];

/** "Defaults" heuristic: localhost host AND no device cert/key configured. */
function looksLikeDefaults(settings) {
  if (!settings) return false;
  const host = String(settings.core_host ?? '').trim().toLowerCase();
  const hasCerts = String(settings.device_cert_path ?? '').trim() !== ''
    && String(settings.device_key_path ?? '').trim() !== '';
  return DEFAULT_HOSTS.includes(host) && !hasCerts;
}

async function loadSettingsForm() {
  const formCard = $('#settings-form');
  clearCardError(formCard);
  try {
    const settings = await invoke('cmd_get_settings', {}, { silent: true });
    state.settingsSnapshot = { ...settings };
    $('#set-core-host').value = String(settings?.core_host ?? '');
    $('#set-core-port').value = String(settings?.core_port ?? '');
    $('#set-ca-path').value = String(settings?.ca_path ?? '');
    $('#set-cert-path').value = String(settings?.device_cert_path ?? '');
    $('#set-key-path').value = String(settings?.device_key_path ?? '');
    const theme = settings?.theme === 'light' ? 'light' : 'dark';
    $('#set-theme').value = theme;
    if (document.documentElement.dataset.theme !== theme) applyTheme(theme);
    $('#first-run-hint').hidden = !looksLikeDefaults(settings);
    renderNetworkCurrent();
  } catch (err) {
    setCardError(formCard, err);
  }
}

/** Read + validate the form; returns the settings object or null. */
function readSettingsForm() {
  const formCard = $('#settings-form');
  const settings = {
    core_host: $('#set-core-host').value.trim(),
    core_port: Number($('#set-core-port').value),
    ca_path: $('#set-ca-path').value.trim(),
    device_cert_path: $('#set-cert-path').value.trim(),
    device_key_path: $('#set-key-path').value.trim(),
    theme: $('#set-theme').value === 'light' ? 'light' : 'dark',
  };
  const problems = [];
  if (!settings.core_host) problems.push('Core host is required.');
  if (!Number.isInteger(settings.core_port) || settings.core_port < 1 || settings.core_port > 65535) {
    problems.push('Core port must be an integer between 1 and 65535.');
  }
  if (problems.length) {
    setCardError(formCard, { kind: 'invalid_input', message: problems.join(' '), retryable: false });
    return null;
  }
  clearCardError(formCard);
  return settings;
}

async function onTestConnection() {
  const settings = readSettingsForm();
  if (!settings) return;
  const box = $('#test-result');
  box.hidden = false;
  box.className = 'test-result';
  fill(box, el('span', { class: 'empty' }, 'Testing…'));
  try {
    const result = await invoke('cmd_test_connection', { settings }, { silent: true });
    const parts = [
      chip(result?.ok ? 'OK' : 'FAILED', result?.ok ? 'ok' : 'danger'),
      result?.core_state ? chip(String(result.core_state), tone(result.core_state)) : null,
      result?.network ? chip(String(result.network).toUpperCase(), result.network === 'mainnet' ? 'ok' : 'warn') : null,
    ];
    box.className = `test-result ${result?.ok ? 'tone-ok' : 'tone-danger'}`;
    fill(box, ...parts.filter(Boolean));
    if (result?.error) box.append(el('div', { class: 'test-error-note' }, String(result.error)));
  } catch (err) {
    box.className = 'test-result tone-danger';
    fill(box, chip('FAILED', 'danger'), el('div', { class: 'test-error-note' }, `[${err.kind}] ${err.message}`));
  }
}

async function onSaveSettings(event) {
  event.preventDefault();
  const settings = readSettingsForm();
  if (!settings) return;
  const formCard = $('#settings-form');
  try {
    const result = await invoke('cmd_save_settings', { settings }, { silent: true });
    if (result?.saved !== true) {
      setCardError(formCard, { kind: 'internal', message: 'Backend did not confirm the save.', retryable: false });
      return;
    }
    localStorage.setItem('dvpn-theme', settings.theme); // offline fallback copy
    toastSuccess('Settings saved — reloading…');
    setTimeout(() => window.location.reload(), 700); // reload after Save, per spec
  } catch (err) {
    setCardError(formCard, err);
    toastError(err);
  }
}

/* --- theme: live preview + localStorage + best-effort backend persist --- */

function applyTheme(theme) {
  const value = theme === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = value;
  try { localStorage.setItem('dvpn-theme', value); } catch { /* storage blocked */ }
}

async function onThemeChange(event) {
  const theme = event.target.value === 'light' ? 'light' : 'dark';
  applyTheme(theme);
  // Persist via cmd_save_settings using the last LOADED snapshot (+ new theme),
  // never the half-edited form, so a theme toggle cannot save invalid fields.
  if (state.settingsSnapshot) {
    const settings = { ...state.settingsSnapshot, theme };
    try {
      await invoke('cmd_save_settings', { settings }, { silent: true });
      state.settingsSnapshot = settings;
    } catch { /* localStorage fallback already applied above */ }
  }
}

/* --- network environment switch (financial safety => confirm modal) --- */

function renderNetworkCurrent() {
  const net = state.status?.network;
  const badge = $('#net-current');
  if (net === 'devnet' || net === 'mainnet') {
    badge.textContent = net.toUpperCase();
    badge.className = `net-badge net-${net}`;
  } else {
    badge.textContent = '—';
    badge.className = 'net-badge net-unknown';
  }
  $('#btn-net-devnet').disabled = net === 'devnet';
  $('#btn-net-mainnet').disabled = net === 'mainnet';
}

async function switchNetwork(target) {
  if (target !== 'devnet' && target !== 'mainnet') return;
  const current = state.status?.network;
  if (current === target) return;
  const confirmed = await confirmModal({
    title: 'Switch network',
    body: el('div', null,
      el('p', null, `Switch the core to ${target}?`),
      el('p', null, 'Cached nodes and sessions are wiped, and funds will move on Solana '
        + `${target === 'mainnet' ? 'MAINNET (real money)' : 'devnet'}.`)),
    confirmText: `Switch to ${target}`,
    danger: target === 'mainnet',
  });
  if (!confirmed) return;
  try {
    const result = await invoke('cmd_set_network', { network: target, confirm: true });
    toastSuccess(`Network switched to ${result?.network ?? target}`);
    state.nodesForSelect = [];          // caches are wiped by the core
    state.selectNodesLoaded = false;
    renderNodeSelect();
    await pollNow();                    // status carries the new network
    renderNetworkCurrent();
  } catch { /* toasted by invoke() */ }
}

/* --- core config viewer (read-only TOML) --- */

async function loadConfig() {
  const pre = $('#config-pre');
  pre.textContent = 'Loading…';
  try {
    const result = await invoke('cmd_get_config', {}, { silent: true });
    pre.textContent = String(result?.toml ?? '—') || '—';
  } catch (err) {
    pre.textContent = `Error loading configuration: [${err.kind}] ${err.message}`;
  }
}

/* =========================================================================
 * 13. Diagnostics tab (manual run button, no polling)
 * ========================================================================= */

async function runDiagnostics() {
  const card = $('#diag-run-card');
  const button = $('#btn-run-diagnostics');
  const summary = $('#diag-summary');
  clearCardError(card);
  button.disabled = true;
  button.textContent = 'Running…';
  $('#diag-content').hidden = true;
  summary.textContent = '';
  try {
    const report = await invoke('cmd_get_diagnostics', {}, { silent: true });
    renderDiagnostics(report);
    toastSuccess('Diagnostics completed');
  } catch (err) {
    setCardError(card, err);
    toastError(err);
  } finally {
    button.disabled = false;
    button.textContent = 'Run diagnostics';
  }
}

function renderDiagnostics(report) {
  $('#diag-content').hidden = false;
  $('#diag-summary').textContent = report
    ? `Generated ${fmtTime(report.generated_at_unix)} · core ${report.core_state || '—'}`
    : '';

  /* component health table */
  fill($('#diag-components-tbody'),
    ...(Array.isArray(report?.components) && report.components.length
      ? report.components.map((c) => el('tr', null,
          el('td', null, c.healthy ? chip('✓', 'ok') : chip('✗', 'danger')),
          el('td', null, c.component ? String(c.component) : '—'),
          el('td', null, c.state ? String(c.state) : '—'),
          el('td', { class: 'mono' }, c.detail ? String(c.detail) : '—'),
        ))
      : [el('tr', { class: 'empty-row' }, el('td', { colspan: '4' }, 'No component data.'))]));

  /* connectivity results */
  fill($('#diag-connectivity-list'),
    ...(Array.isArray(report?.connectivity) && report.connectivity.length
      ? report.connectivity.map((c) => el('li', null,
          chip(c.ok ? 'PASS' : 'FAIL', c.ok ? 'ok' : 'danger'),
          el('span', { class: 'test-name' }, c.test ? String(c.test) : '—'),
          c.latency_ms !== null && c.latency_ms !== undefined
            ? el('span', { class: 'latency' }, `${c.latency_ms} ms`) : null,
          c.detail ? el('span', { class: 'detail' }, String(c.detail)) : null,
        ))
      : [el('li', { class: 'empty' }, 'No connectivity results.')]));

  /* recovery history */
  fill($('#diag-recovery-tbody'),
    ...(Array.isArray(report?.recovery_history) && report.recovery_history.length
      ? report.recovery_history.map((r) => el('tr', null,
          el('td', null, fmtTime(r.timestamp_unix)),
          el('td', null, r.component ? String(r.component) : '—'),
          el('td', null, r.action ? String(r.action) : '—'),
          el('td', null, r.result ? String(r.result) : '—'),
          el('td', { class: 'mono' }, String(r.attempt ?? '—')),
        ))
      : [el('tr', { class: 'empty-row' }, el('td', { colspan: '5' }, 'No recovery events.'))]));

  /* raw JSON sections, collapsible */
  const sections = [
    ['Routing', report?.routing],
    ['Firewall', report?.firewall],
    ['DNS', report?.dns],
    ['Tunnel', report?.tunnel],
    ['Sentinel', report?.sentinel],
    ['Blockchain', report?.blockchain],
  ];
  fill($('#diag-json-blocks'), ...sections.map(([label, value]) => el('details', null,
    el('summary', null, label),
    el('pre', { class: 'json' }, JSON.stringify(value ?? {}, null, 2)),
  )));
}

/* =========================================================================
 * 14. Modal + drawer primitives
 * ========================================================================= */

let modalResolve = null;
let modalLastFocus = null;

/**
 * Promise-based confirmation dialog. Resolves true/false.
 * Escape key, backdrop click and Cancel all resolve false.
 */
function confirmModal({ title, body, confirmText = 'Confirm', cancelText = 'Cancel', danger = false }) {
  return new Promise((resolve) => {
    modalResolve = resolve;
    modalLastFocus = document.activeElement;
    $('#modal-title').textContent = title;
    const bodyEl = $('#modal-body');
    bodyEl.replaceChildren();
    bodyEl.append(typeof body === 'string' ? document.createTextNode(body) : body);
    const confirmBtn = $('#modal-confirm');
    confirmBtn.textContent = confirmText;
    confirmBtn.className = `btn ${danger ? 'btn-danger' : 'btn-primary'}`;
    $('#modal-cancel').textContent = cancelText;
    $('#modal-overlay').hidden = false;
    confirmBtn.focus();
  });
}

function closeModal(result) {
  if (modalResolve === null) return;
  $('#modal-overlay').hidden = true;
  const resolve = modalResolve;
  modalResolve = null;
  resolve(result);
  if (modalLastFocus && modalLastFocus.isConnected) modalLastFocus.focus();
}

let drawerLastFocus = null;

function openDrawer(title, bodyNode) {
  drawerLastFocus = document.activeElement;
  $('#drawer-title').textContent = title;
  fill($('#drawer-body'), bodyNode);
  $('#drawer-overlay').hidden = false;
  $('#drawer-close').focus();
}

function closeDrawer() {
  $('#drawer-overlay').hidden = true;
  fill($('#drawer-body'));
  if (drawerLastFocus && drawerLastFocus.isConnected) drawerLastFocus.focus();
}

/* =========================================================================
 * 15. Sidebar (mobile) + tab router
 * ========================================================================= */

const TABS = {
  dashboard: { onShow: () => { pollNow(); loadNodesForSelect(); } },
  nodes: { onShow: loadNodes },
  wallet: { onShow: loadWallet },
  sessions: { onShow: loadSessions },
  devices: { onShow: loadDevices },
  settings: { onShow: () => { loadSettingsForm(); loadConfig(); } },
  diag: { onShow: null }, // diagnostics run only via its explicit button
};

function switchTab(name) {
  if (!Object.prototype.hasOwnProperty.call(TABS, name)) return;
  state.tab = name;
  for (const btn of $$('.nav-item')) {
    btn.setAttribute('aria-current', btn.dataset.tab === name ? 'page' : 'false');
  }
  for (const panel of $$('.tab-panel')) panel.hidden = panel.id !== `tab-${name}`;
  if (name !== 'dashboard') refreshStatusOnly(); // one-shot; no polling off-Dashboard
  TABS[name].onShow?.();
}

function refreshCurrentTab() {
  if (state.tab === 'dashboard') pollNow();
  else { refreshStatusOnly(); TABS[state.tab].onShow?.(); }
}

function openSidebar() {
  $('#sidebar').classList.add('open');
  $('#sidebar-scrim').hidden = false;
  $('#nav-toggle').setAttribute('aria-expanded', 'true');
}

function closeSidebar() {
  $('#sidebar').classList.remove('open');
  $('#sidebar-scrim').hidden = true;
  $('#nav-toggle').setAttribute('aria-expanded', 'false');
}

/* =========================================================================
 * 16. Boot + event wiring
 * ========================================================================= */

function init() {
  /* navigation */
  for (const btn of $$('.nav-item')) {
    btn.addEventListener('click', () => { switchTab(btn.dataset.tab); closeSidebar(); });
  }
  $('#nav-toggle').addEventListener('click', () => {
    $('#sidebar').classList.contains('open') ? closeSidebar() : openSidebar();
  });
  $('#sidebar-scrim').addEventListener('click', closeSidebar);
  $('#refresh-btn').addEventListener('click', refreshCurrentTab);

  /* dashboard controls */
  $('#btn-connect').addEventListener('click', () => doConnect(selectedNode()));
  $('#btn-reconnect').addEventListener('click', doReconnect);
  $('#btn-disconnect').addEventListener('click', doDisconnect);
  $('#btn-node-reload').addEventListener('click', () => loadNodesForSelect(true));

  /* nodes toolbar: uppercase/2-letter country filter */
  $('#nodes-apply').addEventListener('click', loadNodes);
  $('#nodes-country').addEventListener('input', (e) => {
    e.target.value = e.target.value.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 2);
  });
  $('#nodes-country').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); loadNodes(); }
  });

  /* per-tab refresh buttons */
  $('#wallet-refresh').addEventListener('click', loadWallet);
  $('#sessions-refresh').addEventListener('click', loadSessions);
  $('#devices-refresh').addEventListener('click', loadDevices);

  /* settings */
  $('#settings-form').addEventListener('submit', onSaveSettings);
  $('#btn-test').addEventListener('click', onTestConnection);
  $('#set-theme').addEventListener('change', onThemeChange);
  $('#btn-net-devnet').addEventListener('click', () => switchNetwork('devnet'));
  $('#btn-net-mainnet').addEventListener('click', () => switchNetwork('mainnet'));

  /* diagnostics */
  $('#btn-run-diagnostics').addEventListener('click', runDiagnostics);

  /* modal + drawer */
  $('#modal-confirm').addEventListener('click', () => closeModal(true));
  $('#modal-cancel').addEventListener('click', () => closeModal(false));
  $('#modal-overlay').addEventListener('click', (e) => {
    if (e.target === $('#modal-overlay')) closeModal(false);
  });
  $('#drawer-close').addEventListener('click', closeDrawer);
  $('#drawer-overlay').addEventListener('click', (e) => {
    if (e.target === $('#drawer-overlay')) closeDrawer();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!$('#modal-overlay').hidden) closeModal(false);
      else if (!$('#drawer-overlay').hidden) closeDrawer();
      else if ($('#sidebar').classList.contains('open')) closeSidebar();
    }
  });

  /* catch-up refresh when the window becomes visible again */
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && state.tab === 'dashboard') pollNow();
  });

  /* boot: settings first (authoritative theme), then the dashboard loop */
  loadSettingsForm();
  switchTab('dashboard');
  startPolling();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();

})();
