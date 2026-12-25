const state = {
  token: localStorage.getItem('shield_token') || null,
  groups: [],
  activeGroupId: null,
  activeGroupData: null,
  meta: { pluginPort: 4000, firewallDriver: 'auto' },
  ws: null,
  currentSecretObj: null,
  activeSection: 'groups', // 'groups' | 'attack'
  attackRange: '12h',
  attackData: { driver: 'mock', live: {}, rules: [], whitelistIps: [], whitelistAsns: [], blockedIps: [], metrics: { points: [], rangePeakDrop: 0 }, events: [] },
  chartMeta: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function api(url, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const res = await fetch(url, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.includes('/api/auth/login')) {
    logout();
    throw new Error('Session expired');
  }
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// =========================================================================
// Auth
// =========================================================================
async function boot() {
  if (!state.token) {
    showLogin();
    return;
  }
  try {
    const me = await api('/api/auth/me');
    state.meta = me;
    $('fw-pill').textContent = `FW: ${me.firewallDriver}`;
    $('plugin-port-pill').textContent = `API: ${me.pluginPort}`;
    $('stat-driver').textContent = me.firewallDriver;
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    await loadGroups();
    connectWs();
  } catch {
    showLogin();
  }
}

function showLogin() {
  $('app-view').classList.add('hidden');
  $('login-view').classList.remove('hidden');
}

function logout() {
  localStorage.removeItem('shield_token');
  state.token = null;
  if (state.ws) {
    state.ws.close();
    state.ws = null;
  }
  showLogin();
}

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('login-error').classList.add('hidden');
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        username: $('login-user').value.trim(),
        password: $('login-pass').value,
      }),
    });
    state.token = data.token;
    localStorage.setItem('shield_token', data.token);
    await boot();
  } catch (err) {
    $('login-error').textContent = err.message;
    $('login-error').classList.remove('hidden');
  }
});

$('btn-logout').addEventListener('click', logout);

// =========================================================================
// WebSocket Real-Time Updates
// =========================================================================
function connectWs() {
  if (state.ws) state.ws.close();
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/ws?token=${encodeURIComponent(state.token)}`);
  state.ws = ws;

  ws.onopen = () => {
    $('ws-indicator').textContent = 'WS Live';
    $('ws-indicator').className = 'ws-status online';
  };
  ws.onclose = () => {
    $('ws-indicator').textContent = 'WS Disconnected';
    $('ws-indicator').className = 'ws-status offline';
    if (state.token) {
      setTimeout(connectWs, 3000);
    }
  };
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.event === 'groups_changed') {
        loadGroups();
      } else if (msg.event === 'group_update') {
        const { groupId, proxies, stats, whitelist, blocked } = msg.data;
        const g = state.groups.find((x) => x.id === groupId);
        if (g) {
          g.proxies = proxies;
          g.stats = stats;
          renderGroupList();
        }
        if (state.activeGroupId === groupId) {
          renderGroupStats(stats);
          renderProxies(proxies);
          renderWhitelist(whitelist);
          if (blocked) renderBlocked(blocked);
        }
      } else if (msg.event === 'group_log') {
        if (state.activeGroupId === msg.data.groupId) {
          appendConsoleLine(msg.data.entry);
        }
      } else if (msg.event === 'attack_tick') {
        state.attackData.driver = msg.data.driver || state.attackData.driver;
        state.attackData.live = msg.data.live || {};
        if (Array.isArray(msg.data.blockedIps)) state.attackData.blockedIps = msg.data.blockedIps;
        updateAttackBannerBadge();
        if (state.activeSection === 'attack') {
          renderAttackLiveStats();
          renderAttackBlocked();
          // Append live point smoothly to 12h/1d chart
          if (state.attackRange === '12h' || state.attackRange === '1d') {
            refreshAttackMetrics(false);
          }
        }
      } else if (msg.event === 'attack_snapshot') {
        state.attackData = { ...state.attackData, ...msg.data };
        updateAttackBannerBadge();
        if (state.activeSection === 'attack') renderAttackAll();
      } else if (msg.event === 'attack_event') {
        state.attackData.events = [...(state.attackData.events || []), msg.data].slice(-150);
        if (state.activeSection === 'attack') appendAttackConsoleLine(msg.data);
      }
    } catch {
      // ignore malformed
    }
  };
}

// =========================================================================
// Groups & Proxies
// =========================================================================
async function loadGroups() {
  const data = await api('/api/groups');
  state.groups = data.groups || [];
  renderGroupList();

  if (state.activeGroupId && state.groups.some((g) => g.id === state.activeGroupId)) {
    await selectGroup(state.activeGroupId);
  } else if (state.groups.length > 0) {
    await selectGroup(state.groups[0].id);
  } else {
    state.activeGroupId = null;
    $('group-view').classList.add('hidden');
    $('empty-state').classList.remove('hidden');
  }
}

function renderGroupList() {
  const list = $('group-list');
  if (state.groups.length === 0) {
    list.innerHTML = `<div class="muted small" style="padding:8px;">No groups yet</div>`;
    return;
  }
  list.innerHTML = state.groups
    .map((g) => {
      const active = g.id === state.activeGroupId ? 'active' : '';
      const online = g.stats?.onlineProxies ?? 0;
      const total = g.stats?.totalProxies ?? 0;
      const players = g.stats?.whitelistedPlayers ?? 0;
      return `
        <div class="group-item ${active}" data-gid="${escapeHtml(g.id)}">
          <div class="group-item-name">${escapeHtml(g.name)}</div>
          <div class="group-item-meta">
            <span>● ${online}/${total} online</span>
            <span>${players} whitelisted</span>
          </div>
        </div>
      `;
    })
    .join('');

  list.querySelectorAll('.group-item').forEach((el) => {
    el.addEventListener('click', () => selectGroup(el.dataset.gid));
  });
}

async function selectGroup(groupId) {
  state.activeGroupId = groupId;
  renderGroupList();
  const data = await api(`/api/groups/${encodeURIComponent(groupId)}`);
  state.activeGroupData = data;
  $('empty-state').classList.add('hidden');
  $('group-view').classList.remove('hidden');
  $('group-title').textContent = data.group.name;
  $('group-desc').textContent = data.group.description || `Group ID: ${data.group.id}`;
  renderGroupStats(data.stats);
  renderProxies(data.proxies);
  renderWhitelist(data.whitelist);
  renderBlocked(data.blocked || []);
  renderConsole(data.logs || []);
}

function renderGroupStats(stats) {
  $('stat-online').textContent = stats?.onlineProxies ?? 0;
  $('stat-total').textContent = stats?.totalProxies ?? 0;
  $('stat-players').textContent = stats?.whitelistedPlayers ?? 0;
  $('stat-ips').textContent = stats?.whitelistedIps ?? 0;
}

function renderProxies(proxies) {
  const grid = $('proxy-grid');
  if (!proxies || proxies.length === 0) {
    grid.innerHTML = `<div class="muted small">No proxies in this group yet. Click <strong>+ Add Proxy</strong> to add a mainproxy or backendproxy.</div>`;
    return;
  }
  grid.innerHTML = proxies
    .map((p) => {
      const online = Boolean(p.status?.online);
      const tcp = (p.runningTcpPorts || []).join(', ') || 'none';
      const udp = (p.runningUdpPorts || []).join(', ') || 'none';
      const extra = p.type === 'backendproxy'
        ? `<div>Running TCP: <code>${escapeHtml(tcp)}</code> | UDP: <code>${escapeHtml(udp)}</code></div>`
        : '';
      const pubLine = p.type === 'backendproxy' && p.publicHost
        ? `<div>Remote Reach IP: <code>${escapeHtml(p.publicHost)}</code></div>`
        : '';
      return `
        <div class="proxy-card ${online ? 'online' : ''}">
          <div class="proxy-top">
            <div class="proxy-title">
              <span class="status-dot ${online ? 'online' : ''}"></span>
              <span>${escapeHtml(p.name)}</span>
            </div>
            <span class="type-badge ${escapeHtml(p.type)}">${escapeHtml(p.type)}</span>
          </div>
          <div class="proxy-info">
            <div>Status: <strong style="color:${online ? 'var(--green)' : 'var(--red)'}">${online ? 'ONLINE (LINKED)' : 'OFFLINE'}</strong></div>
            <div>Plugin Endpoint: <code>${escapeHtml(p.host)}:${escapeHtml(p.pluginPort)}</code></div>
            ${pubLine}
            ${extra}
            <div>Players Reported: <strong>${p.status?.playerCount ?? 0}</strong></div>
          </div>
          <div class="proxy-actions">
            <button class="btn btn-primary btn-sm" onclick="window.openSecret('${escapeHtml(p.id)}')">Config / Secret</button>
            <button class="btn btn-ghost btn-sm" onclick="window.openEditProxy('${escapeHtml(p.id)}')">Edit</button>
            <button class="btn btn-ghost btn-sm" onclick="window.regenSecret('${escapeHtml(p.id)}')">Regen Secret</button>
            <button class="btn btn-danger btn-sm" onclick="window.delProxy('${escapeHtml(p.id)}')">Delete</button>
          </div>
        </div>
      `;
    })
    .join('');

  state.activeGroupData = state.activeGroupData || {};
  state.activeGroupData.proxies = proxies;
}

function renderWhitelist(players) {
  const tbody = $('whitelist-tbody');
  $('whitelist-count-label').textContent = `${(players || []).length} entries`;
  if (!players || players.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No players currently whitelisted</td></tr>`;
    return;
  }
  tbody.innerHTML = players
    .map(
      (pl) => `
      <tr>
        <td>${escapeHtml(pl.username || '-')}</td>
        <td>${escapeHtml(pl.uuid)}</td>
        <td>${escapeHtml(pl.ip)}</td>
        <td>${escapeHtml((pl.sources || []).join(', '))}</td>
        <td><span class="state-badge ${escapeHtml(pl.state || 'ACTIVE')}">${escapeHtml(pl.state || 'ACTIVE')}</span></td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button class="btn btn-ghost btn-sm" onclick="window.removeWl('${escapeHtml(pl.ip)}','${escapeHtml(pl.uuid)}','${escapeHtml(pl.username || '')}')">Unwhitelist</button>
            <button class="btn btn-danger btn-sm" onclick="window.blockPerm('${escapeHtml(pl.ip)}','${escapeHtml(pl.uuid)}','${escapeHtml(pl.username || '')}')">Block Perm</button>
          </div>
        </td>
      </tr>`
    )
    .join('');
}

function renderBlocked(blocked) {
  const tbody = $('blocked-tbody');
  $('blocked-count-label').textContent = `${(blocked || []).length} blocked`;
  if (!blocked || blocked.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No blocked players or IPs</td></tr>`;
    return;
  }
  tbody.innerHTML = blocked
    .map((b) => {
      const when = b.blockedAt ? new Date(b.blockedAt).toLocaleString() : '-';
      return `
      <tr>
        <td>${escapeHtml(b.username || '-')}</td>
        <td>${escapeHtml(b.uuid || '-')}</td>
        <td>${escapeHtml(b.ip || '-')}</td>
        <td>${escapeHtml(b.reason || '-')}</td>
        <td>${escapeHtml(when)}</td>
        <td>
          <button class="btn btn-primary btn-sm" onclick="window.unblockPerm('${escapeHtml(b.id)}')">Unblock</button>
        </td>
      </tr>`;
    })
    .join('');
}

function renderConsole(logs) {
  const box = $('group-console');
  box.innerHTML = '';
  logs.forEach(appendConsoleLine);
}

function appendConsoleLine(entry) {
  const box = $('group-console');
  const d = new Date(entry.ts || Date.now());
  const ts = d.toTimeString().slice(0, 8);
  const div = document.createElement('div');
  div.className = `log-line log-${escapeHtml(entry.level || 'INFO')}`;
  div.innerHTML = `<span class="log-ts">[${ts}]</span><span class="log-tag">[${escapeHtml(entry.tag || 'SYS')}]</span><span>${escapeHtml(entry.message)}</span>`;
  box.appendChild(div);
  while (box.children.length > 500) {
    box.removeChild(box.firstChild);
  }
  if ($('chk-autoscroll').checked) {
    box.scrollTop = box.scrollHeight;
  }
}

// =========================================================================
// Global Window Handlers
// =========================================================================
window.openSecret = (proxyId) => {
  const p = (state.activeGroupData?.proxies || []).find((x) => x.id === proxyId);
  if (!p) return;
  const hostGuess = location.hostname || '127.0.0.1';
  const webIp = p.type === 'backendproxy' ? '127.0.0.1' : hostGuess;
  const yaml = `# Auto-generated by Shield Panel for ${p.name} (${p.type})\nweb-ip: "${webIp}"\nweb-port: ${state.meta.pluginPort || 4000}\nsecret: "${p.secret}"\n`;
  state.currentSecretObj = { secret: p.secret, yaml };
  $('secret-yaml-preview').textContent = yaml;
  $('modal-secret').classList.remove('hidden');
};

window.openEditProxy = (proxyId) => {
  const p = (state.activeGroupData?.proxies || []).find((x) => x.id === proxyId);
  if (!p) return;
  const isBackend = p.type === 'backendproxy';
  $('edit-proxy-id').value = p.id;
  $('edit-proxy-type').value = p.type;
  $('edit-proxy-name').value = p.name || '';
  $('edit-main-fields').classList.toggle('hidden', isBackend);
  $('edit-backend-fields').classList.toggle('hidden', !isBackend);

  if (isBackend) {
    $('edit-proxy-bind-host').value = p.host || '0.0.0.0';
    $('edit-proxy-public-host').value = p.publicHost || '';
    $('edit-proxy-port-backend').value = p.pluginPort || '';
    $('edit-proxy-tcp-ports').value = (p.runningTcpPorts || []).join(', ');
    $('edit-proxy-udp-ports').value = (p.runningUdpPorts || []).join(', ');
  } else {
    $('edit-proxy-host').value = p.host || '';
    $('edit-proxy-port-main').value = p.pluginPort || '';
  }
  openModal('modal-edit-proxy');
};

window.regenSecret = async (proxyId) => {
  if (!confirm('Regenerate secret? The proxy must be updated and restarted.')) return;
  await api(`/api/proxies/${encodeURIComponent(proxyId)}/regenerate-secret`, { method: 'POST' });
  await selectGroup(state.activeGroupId);
};

window.delProxy = async (proxyId) => {
  if (!confirm('Delete this proxy and its firewall rules?')) return;
  await api(`/api/proxies/${encodeURIComponent(proxyId)}`, { method: 'DELETE' });
  await selectGroup(state.activeGroupId);
};

window.removeWl = async (ip, uuid, username) => {
  if (!state.activeGroupId) return;
  await api(`/api/groups/${encodeURIComponent(state.activeGroupId)}/whitelist/remove`, {
    method: 'POST',
    body: JSON.stringify({ ip, uuid, username }),
  });
};

window.blockPerm = async (ip, uuid, username) => {
  if (!state.activeGroupId) return;
  if (!confirm(`Permanently block ${username || ip} (${ip})?`)) return;
  await api(`/api/groups/${encodeURIComponent(state.activeGroupId)}/blocked`, {
    method: 'POST',
    body: JSON.stringify({ ip, uuid, username, reason: 'Blocked from whitelist' }),
  });
};

window.unblockPerm = async (blockId) => {
  if (!state.activeGroupId) return;
  await api(`/api/groups/${encodeURIComponent(state.activeGroupId)}/blocked/${encodeURIComponent(blockId)}`, {
    method: 'DELETE',
  });
};

// =========================================================================
// Modals & Forms
// =========================================================================
function openModal(id) { $(id).classList.remove('hidden'); }
function closeModal(id) { $(id).classList.add('hidden'); }

document.querySelectorAll('[data-close]').forEach((el) => {
  el.addEventListener('click', () => closeModal(el.dataset.close));
});

$('btn-open-group-modal').addEventListener('click', () => openModal('modal-group'));
$('btn-empty-create-group').addEventListener('click', () => openModal('modal-group'));
$('btn-open-proxy-modal').addEventListener('click', () => openModal('modal-proxy'));
$('btn-open-block-modal').addEventListener('click', () => openModal('modal-block'));
$('btn-clear-console').addEventListener('click', () => { $('group-console').innerHTML = ''; });

$('form-block').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!state.activeGroupId) return;
  await api(`/api/groups/${encodeURIComponent(state.activeGroupId)}/blocked`, {
    method: 'POST',
    body: JSON.stringify({
      username: $('block-username').value.trim(),
      uuid: $('block-uuid').value.trim(),
      ip: $('block-ip').value.trim(),
      reason: $('block-reason').value.trim() || 'Permanently blocked by admin',
    }),
  });
  $('form-block').reset();
  closeModal('modal-block');
  await selectGroup(state.activeGroupId);
});

$('btn-copy-secret').addEventListener('click', () => {
  if (state.currentSecretObj) navigator.clipboard.writeText(state.currentSecretObj.secret);
});
$('btn-copy-yaml').addEventListener('click', () => {
  if (state.currentSecretObj) navigator.clipboard.writeText(state.currentSecretObj.yaml);
});

$('proxy-type-input').addEventListener('change', (e) => {
  const isBackend = e.target.value === 'backendproxy';
  $('main-fields').classList.toggle('hidden', isBackend);
  $('backend-fields').classList.toggle('hidden', !isBackend);
});

$('form-group').addEventListener('submit', async (e) => {
  e.preventDefault();
  const data = await api('/api/groups', {
    method: 'POST',
    body: JSON.stringify({
      name: $('group-name-input').value.trim(),
      description: $('group-desc-input').value.trim(),
    }),
  });
  $('group-name-input').value = '';
  $('group-desc-input').value = '';
  closeModal('modal-group');
  await loadGroups();
  if (data.group?.id) await selectGroup(data.group.id);
});

$('btn-delete-group').addEventListener('click', async () => {
  if (!state.activeGroupId) return;
  if (!confirm('Delete this entire group and all its proxies?')) return;
  await api(`/api/groups/${encodeURIComponent(state.activeGroupId)}`, { method: 'DELETE' });
  state.activeGroupId = null;
  await loadGroups();
});

$('form-proxy').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!state.activeGroupId) return;
  const type = $('proxy-type-input').value;
  const name = $('proxy-name-input').value.trim();

  const payload =
    type === 'mainproxy'
      ? {
          type,
          name,
          host: $('proxy-host-input').value.trim(),
          pluginPort: parseInt($('proxy-port-main-input').value, 10),
        }
      : {
          type,
          name,
          host: $('proxy-bind-host-input').value.trim() || '0.0.0.0',
          publicHost: $('proxy-public-host-input').value.trim(),
          pluginPort: parseInt($('proxy-port-backend-input').value, 10),
          runningTcpPorts: $('proxy-tcp-ports-input').value.trim(),
          runningUdpPorts: $('proxy-udp-ports-input').value.trim(),
        };

  const data = await api(`/api/groups/${encodeURIComponent(state.activeGroupId)}/proxies`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  closeModal('modal-proxy');
  $('form-proxy').reset();
  $('proxy-type-input').dispatchEvent(new Event('change'));
  await selectGroup(state.activeGroupId);
  if (data.proxy?.id) window.openSecret(data.proxy.id);
});

$('form-edit-proxy').addEventListener('submit', async (e) => {
  e.preventDefault();
  const proxyId = $('edit-proxy-id').value;
  const type = $('edit-proxy-type').value;
  const isBackend = type === 'backendproxy';
  const payload = isBackend
    ? {
        name: $('edit-proxy-name').value.trim(),
        host: $('edit-proxy-bind-host').value.trim() || '0.0.0.0',
        publicHost: $('edit-proxy-public-host').value.trim(),
        pluginPort: parseInt($('edit-proxy-port-backend').value, 10),
        runningTcpPorts: $('edit-proxy-tcp-ports').value.trim(),
        runningUdpPorts: $('edit-proxy-udp-ports').value.trim(),
      }
    : {
        name: $('edit-proxy-name').value.trim(),
        host: $('edit-proxy-host').value.trim(),
        pluginPort: parseInt($('edit-proxy-port-main').value, 10),
      };

  await api(`/api/proxies/${encodeURIComponent(proxyId)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
  closeModal('modal-edit-proxy');
  await selectGroup(state.activeGroupId);
});

// =========================================================================
// ATTACK PROTECTION SECTION (Separate View)
// =========================================================================
function switchSection(section) {
  state.activeSection = section;
  const isAttack = section === 'attack';
  $('nav-groups').classList.toggle('active', !isAttack);
  $('nav-attack').classList.toggle('active', isAttack);
  $('sidebar-groups-section').classList.toggle('hidden', isAttack);

  if (isAttack) {
    $('empty-state').classList.add('hidden');
    $('group-view').classList.add('hidden');
    $('attack-view').classList.remove('hidden');
    loadAttackOverview();
  } else {
    $('attack-view').classList.add('hidden');
    if (state.activeGroupId) {
      $('group-view').classList.remove('hidden');
    } else {
      $('empty-state').classList.remove('hidden');
    }
  }
}

$('nav-groups').addEventListener('click', () => switchSection('groups'));
$('nav-attack').addEventListener('click', () => switchSection('attack'));

async function loadAttackOverview() {
  const data = await api(`/api/attack/overview?range=${encodeURIComponent(state.attackRange)}`);
  state.attackData = data;
  updateAttackBannerBadge();
  renderAttackAll();
}

let lastMetricsFetch = 0;
async function refreshAttackMetrics(force = true) {
  const now = Date.now();
  if (!force && now - lastMetricsFetch < 8000) return;
  lastMetricsFetch = now;
  try {
    const m = await api(`/api/attack/metrics?range=${encodeURIComponent(state.attackRange)}`);
    state.attackData.metrics = m;
    renderAttackChart();
    $('atk-stat-peak-drop').textContent = formatNum(m.rangePeakDrop || 0);
  } catch {
    // ignore
  }
}

function formatNum(n) {
  const num = Number(n || 0);
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(2)}M`;
  if (num >= 10_000) return `${(num / 1_000).toFixed(1)}k`;
  return num.toLocaleString();
}

function updateAttackBannerBadge() {
  const live = state.attackData.live || {};
  $('nav-attack-badge').classList.toggle('hidden', !live.underAttack);
}

function renderAttackAll() {
  renderAttackLiveStats();
  renderAttackRules();
  renderAttackWhitelist();
  renderAttackAsns();
  renderAttackBlocked();
  renderAttackChart();
  renderAttackConsole();
}

function renderAttackAsns() {
  const tbody = $('atk-asn-tbody');
  if (!tbody) return;
  const list = state.attackData.whitelistAsns || [];
  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No whitelisted ASNs yet. Click <strong>+ Whitelist ASN</strong> to whitelist an entire company/ISP.</td></tr>`;
    return;
  }
  tbody.innerHTML = list
    .map((a) => `
      <tr>
        <td><code>${escapeHtml(a.asn)}</code></td>
        <td style="font-family:inherit;font-weight:600;">${escapeHtml(a.orgName || 'Unknown Organization')}</td>
        <td>${formatNum(a.ipv4Count || 0)} IPv4 • ${formatNum(a.ipv6Count || 0)} IPv6</td>
        <td style="font-size:11px;">${a.addedAt ? escapeHtml(new Date(a.addedAt).toLocaleString()) : '-'}</td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button class="btn btn-ghost btn-sm" onclick="window.refreshAtkAsn('${escapeHtml(a.asn)}')">Refresh</button>
            <button class="btn btn-danger btn-sm" onclick="window.removeAtkAsn('${escapeHtml(a.id)}')">Remove</button>
          </div>
        </td>
      </tr>
    `)
    .join('');
}

function renderAttackWhitelist() {
  const tbody = $('atk-whitelist-tbody');
  if (!tbody) return;
  const list = state.attackData.whitelistIps || [];
  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No trusted whitelist IPs yet. Click <strong>+ Whitelist IP</strong> to bypass limits.</td></tr>`;
    return;
  }
  tbody.innerHTML = list
    .map((w) => `
      <tr>
        <td><code>${escapeHtml(w.ip)}</code></td>
        <td style="font-family:inherit;">${escapeHtml(w.note || 'Trusted IP')}</td>
        <td style="font-size:11px;">${w.addedAt ? escapeHtml(new Date(w.addedAt).toLocaleString()) : '-'}</td>
        <td>
          <button class="btn btn-danger btn-sm" onclick="window.removeAtkWl('${escapeHtml(w.id)}')">Remove</button>
        </td>
      </tr>
    `)
    .join('');
}

function renderAttackLiveStats() {
  const live = state.attackData.live || {};
  const banner = $('atk-status-banner');
  const underAtk = Boolean(live.underAttack);
  banner.classList.toggle('attack', underAtk);
  banner.classList.toggle('normal', !underAtk);
  $('atk-status-title').textContent = underAtk
    ? 'UNDER ATTACK — KERNEL MITIGATION ACTIVE'
    : 'SHIELD ACTIVE — TRAFFIC NORMAL';
  $('atk-driver-label').textContent = state.attackData.driver || 'mock';
  $('atk-rule-count').textContent = live.protectedRuleCount ?? 0;

  const d = live.dropsByType || {};
  $('atk-cnt-syn').textContent = formatNum(d.SYN_FLOOD);
  $('atk-cnt-udp').textContent = formatNum(d.UDP_FLOOD);
  $('atk-cnt-conn').textContent = formatNum(d.CONN_FLOOD);
  $('atk-cnt-rate').textContent = formatNum(d.RATE_LIMIT);
  $('atk-cnt-inv').textContent = formatNum(d.INVALID_PKT);

  $('atk-stat-live-pps').textContent = formatNum(live.livePps);
  $('atk-stat-mbps').textContent = `${Number(live.rxMbps || 0).toFixed(2)} Mbps RX`;
  $('atk-stat-drop-pps').textContent = formatNum(live.droppedPps);
  $('atk-stat-total-drops').textContent = `${formatNum(live.totalDroppedPackets)} total dropped`;
  $('atk-peak-range').textContent = state.attackRange;
  $('atk-stat-peak-drop').textContent = formatNum(state.attackData.metrics?.rangePeakDrop ?? live.peakDropPps ?? 0);
  $('atk-stat-alltime-peak').textContent = `All-time: ${formatNum(live.peakDropPps)} pps`;
  $('atk-stat-blocked').textContent = formatNum(live.activeBlockedIps);
  $('atk-stat-blocked-total').textContent = `${formatNum(live.totalBlockedHistory)} recorded`;
}

function renderAttackRules() {
  const tbody = $('atk-rules-tbody');
  const rules = state.attackData.rules || [];
  if (rules.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No protected ports yet. Click <strong>+ Add Port / Range</strong> to enable shield.</td></tr>`;
    return;
  }
  tbody.innerHTML = rules
    .map((r) => `
      <tr>
        <td style="font-family:inherit;font-weight:600;">${escapeHtml(r.name)}</td>
        <td>${escapeHtml(String(r.proto || 'both').toUpperCase())}</td>
        <td><code>${escapeHtml(r.ports)}</code></td>
        <td>${r.synLimit} / ${r.udpLimit} / ${r.ppsLimit} / ${r.connLimit}</td>
        <td>${r.banSeconds}s</td>
        <td><span class="state-badge ${r.enabled ? 'ACTIVE' : 'EXPIRED'}">${r.enabled ? 'ON' : 'OFF'}</span></td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button class="btn btn-ghost btn-sm" onclick="window.toggleAtkRule('${escapeHtml(r.id)}', ${!r.enabled})">${r.enabled ? 'Disable' : 'Enable'}</button>
            <button class="btn btn-primary btn-sm" onclick="window.editAtkRule('${escapeHtml(r.id)}')">Edit</button>
            <button class="btn btn-danger btn-sm" onclick="window.delAtkRule('${escapeHtml(r.id)}')">Delete</button>
          </div>
        </td>
      </tr>
    `)
    .join('');
}

function renderAttackBlocked() {
  const tbody = $('atk-blocked-tbody');
  const q = ($('atk-blocked-search')?.value || '').trim().toLowerCase();
  const list = (state.attackData.blockedIps || []).filter((b) => {
    if (!q) return true;
    const loc = `${b.geo?.country || ''} ${b.geo?.city || ''} ${b.geo?.isp || ''}`.toLowerCase();
    return (
      String(b.ip || '').toLowerCase().includes(q) ||
      String(b.attackType || '').toLowerCase().includes(q) ||
      String(b.reason || '').toLowerCase().includes(q) ||
      loc.includes(q)
    );
  });

  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">No blocked attacker IPs matching filter</td></tr>`;
    return;
  }

  tbody.innerHTML = list
    .map((b) => {
      const g = b.geo || {};
      const parts = [g.countryCode ? `[${g.countryCode}]` : '', g.country || 'Unknown', g.city || ''].filter(Boolean).join(' ');
      const ispLine = g.isp ? `<div class="muted small" style="font-family:inherit;">${escapeHtml(g.isp)}</div>` : '';
      const when = b.blockedAt ? new Date(b.blockedAt).toLocaleString() : '-';
      const pktsNum = Number(b.packets || 0);
      const ppsNum = Number(b.ppsAtBlock || 0);
      const pktMain = pktsNum > 0 ? `${formatNum(pktsNum)} pkts` : (b.attackType === 'MANUAL_BLOCK' ? 'Manual' : '-');
      const pktSubParts = [];
      if (ppsNum > 0) pktSubParts.push(`~${formatNum(ppsNum)} pps`);
      if (b.limitLabel) pktSubParts.push(`limit: ${b.limitLabel}`);
      const pktSub = pktSubParts.length > 0
        ? `<div class="muted small" style="font-family:inherit;">${escapeHtml(pktSubParts.join(' • '))}</div>`
        : '';
      const statusBadge = !b.active
        ? `<span class="state-badge EXPIRED">EXPIRED</span>`
        : b.permanent
          ? `<span class="state-badge PERM">PERM</span>`
          : `<span class="state-badge ACTIVE">ACTIVE</span>`;
      return `
        <tr>
          <td>${escapeHtml(b.ip)}</td>
          <td style="font-family:inherit;"><div>${escapeHtml(parts)}</div>${ispLine}</td>
          <td><span class="atk-type-badge ${escapeHtml(b.attackType)}">${escapeHtml(b.attackType)}</span></td>
          <td><div><strong>${escapeHtml(pktMain)}</strong></div>${pktSub}</td>
          <td style="font-family:inherit;font-size:12px;">${escapeHtml(b.reason || '-')}</td>
          <td><code>${escapeHtml(b.portLabel || '-')}</code></td>
          <td style="font-size:11px;">${escapeHtml(when)}</td>
          <td>${statusBadge}</td>
          <td>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              ${b.active ? `<button class="btn btn-primary btn-sm" onclick="window.unblockAtkIp('${escapeHtml(b.id)}')">Unblock</button>` : ''}
              <button class="btn btn-ghost btn-sm" onclick="window.trustAtkIp('${escapeHtml(b.ip)}')">Whitelist</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join('');
}

function renderAttackConsole() {
  const box = $('atk-console');
  box.innerHTML = '';
  (state.attackData.events || []).forEach(appendAttackConsoleLine);
}

function appendAttackConsoleLine(entry) {
  const box = $('atk-console');
  if (!box) return;
  const d = new Date(entry.ts || Date.now());
  const ts = d.toTimeString().slice(0, 8);
  const div = document.createElement('div');
  div.className = `log-line log-${escapeHtml(entry.level || 'INFO')}`;
  div.innerHTML = `<span class="log-ts">[${ts}]</span><span class="log-tag">[${escapeHtml(entry.type || 'ATK')}]</span><span>${escapeHtml(entry.message)}</span>`;
  box.appendChild(div);
  while (box.children.length > 250) box.removeChild(box.firstChild);
  box.scrollTop = box.scrollHeight;
}

// =========================================================================
// Custom Offline HTML5 Canvas Traffic & Drop Chart
// =========================================================================
function renderAttackChart() {
  const canvas = $('atk-chart');
  if (!canvas) return;
  const rect = canvas.parentElement.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(300, Math.floor(rect.width || 900));
  const height = Math.max(180, Math.floor(rect.height || 270));
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const pts = state.attackData.metrics?.points || [];
  const pad = { top: 20, right: 18, bottom: 32, left: 56 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  // Background grid
  const maxVal = Math.max(10, ...pts.map((p) => Math.max(p.livePps || 0, p.dropPps || 0)));
  const niceMax = Math.ceil(maxVal * 1.15);

  ctx.strokeStyle = 'rgba(35, 45, 66, 0.7)';
  ctx.lineWidth = 1;
  ctx.font = '11px Consolas, monospace';
  ctx.fillStyle = '#64748b';
  for (let i = 0; i <= 4; i++) {
    const y = pad.top + (plotH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(pad.left + plotW, y);
    ctx.stroke();
    const val = Math.round(niceMax * (1 - i / 4));
    ctx.textAlign = 'right';
    ctx.fillText(formatNum(val), pad.left - 8, y + 4);
  }

  if (pts.length === 0) {
    ctx.fillStyle = '#64748b';
    ctx.textAlign = 'center';
    ctx.font = '13px sans-serif';
    ctx.fillText('Collecting live traffic samples...', pad.left + plotW / 2, pad.top + plotH / 2);
    state.chartMeta = null;
    return;
  }

  const xOf = (i) => (pts.length === 1 ? pad.left + plotW / 2 : pad.left + (plotW * i) / (pts.length - 1));
  const yOf = (v) => pad.top + plotH - (Math.max(0, v) / niceMax) * plotH;

  function drawSeries(getter, stroke, fillTop, fillBot) {
    ctx.beginPath();
    pts.forEach((p, i) => {
      const x = xOf(i);
      const y = yOf(getter(p));
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.lineTo(xOf(pts.length - 1), pad.top + plotH);
    ctx.lineTo(xOf(0), pad.top + plotH);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, fillBot);
    ctx.fillStyle = grad;
    ctx.fill();
  }

  drawSeries((p) => p.livePps || 0, '#06b6d4', 'rgba(6, 182, 212, 0.28)', 'rgba(6, 182, 212, 0.01)');
  drawSeries((p) => p.dropPps || 0, '#ef4444', 'rgba(239, 68, 68, 0.34)', 'rgba(239, 68, 68, 0.02)');

  // X-axis time labels
  ctx.fillStyle = '#64748b';
  ctx.textAlign = 'center';
  ctx.font = '10px Consolas, monospace';
  const labelCount = Math.min(6, pts.length);
  for (let i = 0; i < labelCount; i++) {
    const idx = Math.floor((i * (pts.length - 1)) / Math.max(1, labelCount - 1));
    const d = new Date(pts[idx].ts);
    const lbl = state.attackRange === '12h' || state.attackRange === '1d'
      ? d.toTimeString().slice(0, 5)
      : `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, '0')}h`;
    ctx.fillText(lbl, xOf(idx), height - 10);
  }

  state.chartMeta = { pts, pad, plotW, plotH, width, height };
}

$('atk-chart').addEventListener('mousemove', (e) => {
  const meta = state.chartMeta;
  const tip = $('atk-chart-tooltip');
  if (!meta || meta.pts.length === 0) {
    tip.classList.add('hidden');
    return;
  }
  const rect = $('atk-chart').getBoundingClientRect();
  const mx = e.clientX - rect.left;
  const rel = (mx - meta.pad.left) / meta.plotW;
  const idx = Math.max(0, Math.min(meta.pts.length - 1, Math.round(rel * (meta.pts.length - 1))));
  const pt = meta.pts[idx];
  tip.innerHTML =
    `<div>${new Date(pt.ts).toLocaleString()}</div>` +
    `<div style="color:#22d3ee;">Live : ${formatNum(pt.livePps)} pps (${Number(pt.rxMbps || 0).toFixed(2)} Mbps)</div>` +
    `<div style="color:#f87171;">Drop : ${formatNum(pt.dropPps)} pps (peak ${formatNum(pt.peakDropPps || pt.dropPps)})</div>`;
  tip.style.left = `${Math.min(meta.width - 220, Math.max(12, mx + 12))}px`;
  tip.style.top = '16px';
  tip.classList.remove('hidden');
});

$('atk-chart').addEventListener('mouseleave', () => $('atk-chart-tooltip').classList.add('hidden'));
window.addEventListener('resize', () => { if (state.activeSection === 'attack') renderAttackChart(); });

// Range tabs (12h, 1d, 7d, 14d, 30d)
document.querySelectorAll('#atk-range-tabs .range-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#atk-range-tabs .range-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.attackRange = btn.dataset.range;
    $('atk-peak-range').textContent = state.attackRange;
    refreshAttackMetrics(true);
  });
});

// Rules & Blocklist Handlers
$('btn-open-rule-modal').addEventListener('click', () => {
  $('atk-rule-modal-title').textContent = 'Add Protected Port / Range';
  $('atk-rule-id').value = '';
  $('form-atk-rule').reset();
  openModal('modal-atk-rule');
});

$('form-atk-rule').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = $('atk-rule-id').value;
  const payload = {
    name: $('atk-rule-name').value.trim(),
    proto: $('atk-rule-proto').value,
    ports: $('atk-rule-ports').value.trim(),
    synLimit: parseInt($('atk-rule-syn').value, 10),
    udpLimit: parseInt($('atk-rule-udp').value, 10),
    ppsLimit: parseInt($('atk-rule-pps').value, 10),
    connLimit: parseInt($('atk-rule-conn').value, 10),
    burst: parseInt($('atk-rule-burst').value, 10),
    banSeconds: parseInt($('atk-rule-ban').value, 10),
  };
  if (id) {
    await api(`/api/attack/rules/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
  } else {
    await api('/api/attack/rules', { method: 'POST', body: JSON.stringify(payload) });
  }
  closeModal('modal-atk-rule');
  await loadAttackOverview();
});

window.editAtkRule = (ruleId) => {
  const r = (state.attackData.rules || []).find((x) => x.id === ruleId);
  if (!r) return;
  $('atk-rule-modal-title').textContent = 'Edit Protected Port / Range';
  $('atk-rule-id').value = r.id;
  $('atk-rule-name').value = r.name || '';
  $('atk-rule-proto').value = r.proto || 'both';
  $('atk-rule-ports').value = r.ports || '';
  $('atk-rule-syn').value = r.synLimit;
  $('atk-rule-udp').value = r.udpLimit;
  $('atk-rule-pps').value = r.ppsLimit;
  $('atk-rule-conn').value = r.connLimit;
  $('atk-rule-burst').value = r.burst;
  $('atk-rule-ban').value = r.banSeconds;
  openModal('modal-atk-rule');
};

window.toggleAtkRule = async (ruleId, enabled) => {
  await api(`/api/attack/rules/${encodeURIComponent(ruleId)}`, { method: 'PUT', body: JSON.stringify({ enabled }) });
  await loadAttackOverview();
};

window.delAtkRule = async (ruleId) => {
  if (!confirm('Remove this protected port rule from kernel firewall?')) return;
  await api(`/api/attack/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
  await loadAttackOverview();
};

$('btn-open-atk-asn-modal').addEventListener('click', () => {
  $('atk-asn-error').classList.add('hidden');
  openModal('modal-atk-asn');
});

$('form-atk-asn').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errBox = $('atk-asn-error');
  const btn = $('btn-submit-atk-asn');
  errBox.classList.add('hidden');
  btn.disabled = true;
  btn.textContent = 'Looking up ASN...';
  try {
    await api('/api/attack/whitelist-asn', {
      method: 'POST',
      body: JSON.stringify({ asn: $('atk-asn-input').value.trim() }),
    });
    $('form-atk-asn').reset();
    closeModal('modal-atk-asn');
    await loadAttackOverview();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Lookup & Whitelist ASN';
  }
});

window.refreshAtkAsn = async (asn) => {
  await api('/api/attack/whitelist-asn', {
    method: 'POST',
    body: JSON.stringify({ asn }),
  });
  await loadAttackOverview();
};

window.removeAtkAsn = async (asnId) => {
  if (!confirm('Remove this entire ASN from kernel whitelist?')) return;
  await api(`/api/attack/whitelist-asn/${encodeURIComponent(asnId)}`, { method: 'DELETE' });
  await loadAttackOverview();
};

$('btn-open-atk-wl-modal').addEventListener('click', () => openModal('modal-atk-wl'));
$('form-atk-wl').addEventListener('submit', async (e) => {
  e.preventDefault();
  await api('/api/attack/whitelist', {
    method: 'POST',
    body: JSON.stringify({
      ip: $('atk-wl-ip').value.trim(),
      note: $('atk-wl-note').value.trim() || 'Trusted IP / Proxy',
    }),
  });
  $('form-atk-wl').reset();
  closeModal('modal-atk-wl');
  await loadAttackOverview();
});

window.removeAtkWl = async (wlId) => {
  await api(`/api/attack/whitelist/${encodeURIComponent(wlId)}`, { method: 'DELETE' });
  await loadAttackOverview();
};

window.trustAtkIp = async (ip) => {
  await api('/api/attack/whitelist', {
    method: 'POST',
    body: JSON.stringify({ ip, note: 'Whitelisted from Blocked list' }),
  });
  await loadAttackOverview();
};

$('btn-open-atk-block-modal').addEventListener('click', () => openModal('modal-atk-block'));
$('form-atk-block').addEventListener('submit', async (e) => {
  e.preventDefault();
  await api('/api/attack/block', {
    method: 'POST',
    body: JSON.stringify({
      ip: $('atk-block-ip').value.trim(),
      attackType: $('atk-block-type').value,
      reason: $('atk-block-reason').value.trim(),
      durationSeconds: parseInt($('atk-block-dur').value, 10) || 0,
    }),
  });
  $('form-atk-block').reset();
  closeModal('modal-atk-block');
  await loadAttackOverview();
});

window.unblockAtkIp = async (blockId) => {
  await api(`/api/attack/blocked/${encodeURIComponent(blockId)}`, { method: 'DELETE' });
  await loadAttackOverview();
};

$('btn-atk-clear-expired').addEventListener('click', async () => {
  await api('/api/attack/blocked/clear-expired', { method: 'POST' });
  await loadAttackOverview();
});

$('atk-blocked-search').addEventListener('input', () => renderAttackBlocked());
$('btn-clear-atk-console').addEventListener('click', () => { $('atk-console').innerHTML = ''; });

boot();
