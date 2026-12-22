const $ = (selector) => document.querySelector(selector);
const state = { csrf: '', authenticated: false, writesConfigured: false, demo: false, discovery: null, records: [], editingId: null };
const fields = ['rack', 'patch_panel', 'patch_port', 'room_socket', 'notes'];
let toastTimer;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
  return node;
}
function showToast(message, error = false) {
  const toast = $('#toast'); toast.textContent = message; toast.classList.toggle('error', error); toast.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => toast.classList.remove('show'), 3600);
}
async function api(url, options = {}) {
  const headers = { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) };
  if (options.write) headers['X-CSRF-Token'] = state.csrf;
  const response = await fetch(url, { ...options, headers, credentials: 'same-origin' });
  const data = response.status === 204 ? null : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data?.error || `Request failed (${response.status})`);
  return data;
}
function display(value) { return value === null || value === undefined || value === '' ? 'Unknown' : String(value); }
function setValue(id, value, suffix = '') {
  const node = document.getElementById(id); node.textContent = value === null || value === undefined || value === '' ? 'Unknown' : `${value}${suffix}`;
  node.classList.toggle('unknown', value === null || value === undefined || value === '');
}
function formatDuration(seconds) {
  if (!Number.isFinite(seconds)) return 'Unknown';
  const days = Math.floor(seconds / 86400); const hours = Math.floor(seconds % 86400 / 3600); const minutes = Math.floor(seconds % 3600 / 60);
  return [days ? `${days}d` : '', hours ? `${hours}h` : '', `${minutes}m`].filter(Boolean).join(' ');
}
function renderLink(side, link = {}) {
  const isUp = link.carrier === 'up';
  setValue(`${side}-link-state`, display(link.carrier).replace(/^./, c => c.toUpperCase()));
  const detail = [link.interface, link.speed_mbps ? `${link.speed_mbps} Mbps` : null, link.duplex].filter(Boolean).join(' · ') || 'Interface status';
  document.getElementById(`${side}-link-detail`).textContent = detail;
  document.getElementById(`${side}-link-state`).classList.toggle('unknown', link.carrier === 'unknown' || !link.carrier);
  if (isUp) document.getElementById(`${side}-link-state`).classList.remove('unknown');
}
function addKV(container, label, value) {
  const item = el('div', 'kv'); const term = el('dt', '', label); const definition = el('dd', '', display(value));
  if (value === null || value === undefined || value === '') definition.classList.add('unknown');
  item.append(term, definition); container.append(item);
}
function renderDiscovery(data) {
  state.discovery = data;
  $('#session-label').textContent = `Session ${data.session_id || 'unknown'}`;
  const sw = data.switch || {};
  const switchFields = [['Switch name', sw.name], ['Vendor', sw.vendor], ['Model', sw.model], ['Switch port', sw.port_id || sw.port_description], ['Management IP', sw.management_ip], ['Chassis ID', sw.chassis_id], ['VLAN', sw.vlan], ['Confidence', sw.confidence]];
  const details = $('#switch-details'); details.replaceChildren(); switchFields.forEach(([label, value]) => addKV(details, label, value));
  $('#switch-protocol').textContent = display(sw.protocol);
  const evidence = $('#switch-evidence'); evidence.replaceChildren();
  if (Array.isArray(sw.evidence) && sw.evidence.length) {
    sw.evidence.forEach(item => { const line = el('div', 'evidence-item'); line.textContent = [item.source, item.field, item.observed_at_utc].filter(Boolean).join(' · '); evidence.append(line); });
  } else evidence.append(el('div', 'evidence-item', 'No switch evidence recorded.'));
  const endpoints = Array.isArray(data.endpoints) ? data.endpoints : [];
  $('#endpoint-count').textContent = `${endpoints.length} ${endpoints.length === 1 ? 'device' : 'devices'}`;
  const list = $('#endpoint-list'); list.replaceChildren();
  if (!endpoints.length) {
    const empty = el('div', 'empty-state'); empty.append(el('strong', '', 'No endpoint observations'), el('span', '', 'Device details will appear here when discovery is connected.')); list.append(empty);
  } else endpoints.forEach(endpoint => {
    const card = el('article', 'endpoint-card'); const head = el('div', 'endpoint-head');
    head.append(el('span', 'endpoint-mac', endpoint.mac || 'Unknown MAC'), el('span', 'tag', display(endpoint.confidence)));
    const dl = document.createElement('dl');
    [['IPv4', endpoint.ipv4], ['IPv6', endpoint.ipv6], ['Hostname', endpoint.hostnames], ['Vendor hint', endpoint.vendor_hint], ['Device hint', endpoint.device_type_hint], ['First seen', endpoint.first_seen_utc], ['Last seen', endpoint.last_seen_utc]].forEach(([label, value]) => {
      dl.append(el('dt', '', label)); const dd = el('dd'); dd.textContent = Array.isArray(value) ? (value.join(', ') || 'Unknown') : display(value); if (dd.textContent === 'Unknown') dd.classList.add('unknown'); dl.append(dd);
    });
    card.append(head, dl); list.append(card);
  });
  const warning = (data.warnings || []).join(' ');
  $('#demo-banner').classList.toggle('hidden', !state.demo);
  $('#offline-banner').classList.toggle('hidden', state.demo || !warning);
  $('#save-button').disabled = !state.authenticated;
  $('#reset-button').disabled = !state.authenticated;
}
function renderStatus(data) {
  $('#bridge-state').textContent = display(data.bridge_state);
  renderLink('switch', data.links?.switch_side || {}); renderLink('edge', data.links?.edge_side || {});
  $('#uptime').textContent = formatDuration(data.uptime_seconds);
  $('#temperature').textContent = data.temperature_c === null || data.temperature_c === undefined ? 'Temperature unavailable' : `${data.temperature_c} °C`;
}
function locationText(record) { return [record.rack, record.patch_panel, record.patch_port, record.room_socket].filter(Boolean).join(' · ') || 'Not documented'; }
function renderRecords() {
  const query = $('#record-search').value.trim().toLowerCase();
  const records = state.records.filter(record => {
    const sw = record.evidence?.switch || {};
    return [record.saved_at_utc, sw.name, sw.model, sw.port_id, sw.port_description, record.rack, record.patch_panel, record.patch_port, record.room_socket, record.notes].some(value => String(value || '').toLowerCase().includes(query));
  });
  $('#record-count').textContent = `${records.length} ${records.length === 1 ? 'record' : 'records'}${query ? ' found' : ''}`;
  const body = $('#records-body'); body.replaceChildren();
  if (!records.length) { const row = document.createElement('tr'); const cell = el('td', 'empty-cell', state.records.length ? 'No records match your search.' : 'No saved connections yet.'); cell.colSpan = 6; row.append(cell); body.append(row); return; }
  records.forEach(record => {
    const row = document.createElement('tr'); const evidence = record.evidence || {}; const sw = evidence.switch || {};
    const saved = el('td'); saved.append(el('div', 'table-main', formatDate(record.saved_at_utc)), el('div', 'table-sub', record.session_id || ''));
    const switchCell = el('td'); switchCell.append(el('div', 'table-main', sw.name || 'Unknown switch'), el('div', 'table-sub', [sw.model, sw.port_id || sw.port_description].filter(Boolean).join(' · ') || 'Port unknown'));
    const loc = el('td', '', locationText(record)); const devices = el('td', '', String((evidence.endpoints || []).length)); const notes = el('td', '', record.notes || '—');
    const actions = el('td', 'table-actions'); const edit = el('button', 'text-button', 'Edit'); edit.type = 'button'; edit.disabled = !state.authenticated; edit.addEventListener('click', () => editRecord(record)); actions.append(edit);
    row.append(saved, switchCell, loc, devices, notes, actions); body.append(row);
  });
}
function formatDate(value) { if (!value) return 'Unknown date'; const date = new Date(value); return Number.isNaN(date.getTime()) ? value : date.toLocaleString(); }
function editRecord(record) {
  state.editingId = record.id;
  fields.forEach(name => { $('#record-form').elements[name].value = record[name] || ''; });
  $('#save-button').textContent = 'Update record'; $('#record-form').scrollIntoView({ behavior: 'smooth', block: 'center' });
  $('#record-form').elements.rack.focus();
}
function updateAuthUI() {
  $('#login-open').classList.toggle('hidden', state.authenticated);
  $('#logout-button').classList.toggle('hidden', !state.authenticated);
  $('#write-hint').textContent = !state.writesConfigured ? 'Writes disabled: configure PNI_PASSWORD on the appliance.' : state.authenticated ? 'Signed in. You can save snapshots and edit records.' : 'Sign in to save or edit records.';
  $('#save-button').disabled = !state.authenticated; $('#reset-button').disabled = !state.authenticated;
  renderRecords();
}
async function loadRecords() {
  try { state.records = await api('/api/records'); renderRecords(); }
  catch (error) { $('#records-body').replaceChildren(); const row = document.createElement('tr'); const cell = el('td', 'empty-cell', error.message); cell.colSpan = 6; row.append(cell); $('#records-body').append(row); }
}
async function refresh() {
  try {
    const [status, discovery] = await Promise.all([api('/api/status'), api('/api/discovery')]);
    renderStatus(status); renderDiscovery(discovery); $('#connection-label').textContent = 'Dashboard connected'; $('.connection').classList.remove('down');
  } catch (error) { $('#connection-label').textContent = 'Dashboard unavailable'; $('.connection').classList.add('down'); }
}
async function initialize() {
  try {
    const info = await api('/api/session'); state.csrf = info.csrf_token; state.authenticated = info.authenticated; state.writesConfigured = info.writes_configured; state.demo = info.demo_mode;
    updateAuthUI(); await Promise.all([refresh(), loadRecords()]);
  } catch (error) { showToast(`Could not initialize dashboard: ${error.message}`, true); }
}
$('#login-open').addEventListener('click', () => { $('#login-error').textContent = ''; $('#login-dialog').showModal(); $('#password').focus(); });
$('#login-close').addEventListener('click', () => $('#login-dialog').close());
$('#login-form').addEventListener('submit', async event => {
  event.preventDefault(); $('#login-error').textContent = '';
  try { const result = await api('/api/login', { method: 'POST', write: true, body: JSON.stringify({ password: $('#password').value }) }); state.authenticated = result.authenticated; state.csrf = result.csrf_token; $('#password').value = ''; $('#login-dialog').close(); updateAuthUI(); showToast('Signed in.'); }
  catch (error) { $('#login-error').textContent = error.message; }
});
$('#logout-button').addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST', write: true }); state.authenticated = false; state.csrf = ''; state.editingId = null; updateAuthUI(); showToast('Signed out.'); }
  catch (error) { showToast(error.message, true); }
});
$('#record-form').addEventListener('submit', async event => {
  event.preventDefault(); if (!state.authenticated) return;
  const payload = Object.fromEntries(fields.map(name => [name, $('#record-form').elements[name].value.trim()]));
  try {
    if (state.editingId !== null) await api(`/api/records/${state.editingId}`, { method: 'PATCH', write: true, body: JSON.stringify(payload) });
    else await api('/api/records', { method: 'POST', write: true, body: JSON.stringify(payload) });
    state.editingId = null; $('#record-form').reset(); $('#save-button').textContent = 'Save snapshot'; await loadRecords(); showToast('Connection record saved.');
  } catch (error) { showToast(error.message, true); }
});
$('#reset-button').addEventListener('click', async () => {
  if (!confirm('Start a new discovery session? This clears the current in-memory session, not saved records.')) return;
  try {
    const result = await api('/api/session/reset', { method: 'POST', write: true });
    if (result.reset_requested) { showToast('Reset requested; waiting for capture service.'); await refresh(); }
    else { renderDiscovery(result); showToast('New session started.'); }
  } catch (error) { showToast(error.message, true); }
});
$('#record-search').addEventListener('input', renderRecords);
initialize();
setInterval(refresh, 10000);
