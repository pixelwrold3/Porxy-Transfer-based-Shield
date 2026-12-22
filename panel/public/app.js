const state = {
  token: localStorage.getItem('shield_token') || null,
  groups: [],
  activeGroupId: null,
  activeGroupData: null,
  meta: { pluginPort: 4000, firewallDriver: 'auto' },
  ws: null,
  currentSecretObj: null,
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

boot();
