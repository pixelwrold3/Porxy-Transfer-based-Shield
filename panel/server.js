const http = require('http');
const path = require('path');
const express = require('express');
const { WebSocketServer } = require('ws');
const config = require('./lib/config');
const auth = require('./lib/auth');
const store = require('./lib/store');
const { FirewallManager, normalizeIp } = require('./lib/firewall');
const { AttackProtectionEngine } = require('./lib/attack');

const firewall = new FirewallManager();
const attackEngine = new AttackProtectionEngine();

// =========================================================================
// WebSocket Broadcast Helper (Admin Panel Live Updates)
// =========================================================================
const adminClients = new Set();

function broadcast(event, payload) {
  const data = JSON.stringify({ event, data: payload, ts: Date.now() });
  for (const ws of adminClients) {
    if (ws.readyState === 1) {
      ws.send(data);
    }
  }
}

function logAndBroadcast(groupId, level, tag, message) {
  const entry = store.addGroupLog(groupId, level, tag, message);
  broadcast('group_log', { groupId, entry });
  return entry;
}

function broadcastGroupSnapshot(groupId) {
  const group = store.getGroup(groupId);
  if (!group) return;
  broadcast('group_update', {
    groupId,
    proxies: store.listProxiesByGroup(groupId),
    stats: store.getGroupStats(groupId),
    whitelist: store.getUniqueWhitelistedPlayers(groupId),
    blocked: store.listBlocked(groupId),
  });
}

// Helper: peer info sent to plugins so mainproxy <-> backendproxy auto-discover each other
function buildPeersForProxy(proxy) {
  const group = store.getGroup(proxy.groupId);
  const all = store.listProxiesByGroup(proxy.groupId);
  return {
    groupId: proxy.groupId,
    groupName: group ? group.name : '',
    groupSecret: group ? group.groupSecret : '',
    self: {
      id: proxy.id,
      name: proxy.name,
      type: proxy.type,
      host: proxy.host,
      publicHost: proxy.publicHost,
      pluginPort: proxy.pluginPort,
      runningTcpPorts: proxy.runningTcpPorts,
      runningUdpPorts: proxy.runningUdpPorts,
    },
    peers: all
      .filter((p) => p.id !== proxy.id)
      .map((p) => ({
        id: p.id,
        name: p.name,
        type: p.type,
        host: p.publicHost || p.host,
        bindHost: p.host,
        pluginPort: p.pluginPort,
        runningTcpPorts: p.runningTcpPorts,
        runningUdpPorts: p.runningUdpPorts,
        online: p.status.online,
      })),
  };
}

// Helper: sync kernel whitelist for all backend proxies in a group when an IP is added/removed
async function kernelAllowForGroup(groupId, ip, username, uuid, sourceProxy) {
  const backends = store.listProxiesByGroup(groupId).filter((p) => p.type === 'backendproxy');
  for (const backend of backends) {
    try {
      const res = await firewall.allowIp(backend, ip);
      logAndBroadcast(
        groupId,
        'FW',
        'WHITELIST',
        `IP ${ip} | UID ${uuid} | USER ${username} -> KERNEL ALLOW on ${backend.name} (TCP:${(backend.runningTcpPorts || []).join(',') || '-'} UDP:${(backend.runningUdpPorts || []).join(',') || '-'}) [${res.driver}] via ${sourceProxy.name}`
      );
    } catch (err) {
      logAndBroadcast(groupId, 'ERROR', 'FW_ERR', `Failed to allow ${ip} on ${backend.name}: ${err.message}`);
    }
  }
}

async function kernelRemoveForGroupIfUnused(groupId, ip, username, uuid, sourceProxy) {
  const remaining = store.countSessionsByIp(groupId, ip);
  if (remaining > 0) {
    logAndBroadcast(
      groupId,
      'INFO',
      'REF_KEEP',
      `IP ${ip} kept whitelisted (${remaining} active session(s) still linked) after ${username} unlinked from ${sourceProxy.name}`
    );
    return;
  }
  const backends = store.listProxiesByGroup(groupId).filter((p) => p.type === 'backendproxy');
  for (const backend of backends) {
    try {
      const res = await firewall.removeIp(backend, ip);
      logAndBroadcast(
        groupId,
        'WARN',
        'UNWHITELIST',
        `IP ${ip} | UID ${uuid} | USER ${username} -> KERNEL REMOVE on ${backend.name} [${res.driver}] (no active proxy sessions)`
      );
    } catch (err) {
      logAndBroadcast(groupId, 'ERROR', 'FW_ERR', `Failed to remove ${ip} on ${backend.name}: ${err.message}`);
    }
  }
}

// =========================================================================
// 1. ADMIN WEB PANEL SERVER (PANEL_PORT)
// =========================================================================
const panelApp = express();
panelApp.use(express.json({ limit: '1mb' }));
panelApp.use(express.static(path.join(__dirname, 'public')));

// Health
panelApp.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    firewallDriver: firewall.getDriver(),
    pluginPort: config.pluginPort,
    panelPort: config.panelPort,
  });
});

// Login
panelApp.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!auth.verifyCredentials(username, password)) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  const token = auth.signToken(username);
  return res.json({ token, username });
});

panelApp.get('/api/auth/me', auth.requireAdmin, (req, res) => {
  res.json({
    username: req.user.sub,
    firewallDriver: firewall.getDriver(),
    pluginPort: config.pluginPort,
    panelPort: config.panelPort,
    rateLimitPerIp: config.rateLimitPerIp,
    maxConnPerIp: config.maxConnPerIp,
    banSeconds: config.banSeconds,
  });
});

// Groups
panelApp.get('/api/groups', auth.requireAdmin, (_req, res) => {
  res.json({ groups: store.listGroups() });
});

panelApp.post('/api/groups', auth.requireAdmin, (req, res) => {
  const { name, description } = req.body || {};
  if (!name || !String(name).trim()) {
    return res.status(400).json({ error: 'Group name is required' });
  }
  const group = store.createGroup(name, description);
  logAndBroadcast(group.id, 'SUCCESS', 'GROUP', `Group "${group.name}" created`);
  broadcast('groups_changed', {});
  res.status(201).json({ group });
});

panelApp.get('/api/groups/:groupId', auth.requireAdmin, (req, res) => {
  const group = store.getGroup(req.params.groupId);
  if (!group) return res.status(404).json({ error: 'Group not found' });
  res.json({
    group,
    proxies: store.listProxiesByGroup(group.id),
    stats: store.getGroupStats(group.id),
    whitelist: store.getUniqueWhitelistedPlayers(group.id),
    blocked: store.listBlocked(group.id),
    logs: store.getGroupLogs(group.id, 300),
  });
});

panelApp.delete('/api/groups/:groupId', auth.requireAdmin, async (req, res) => {
  const removed = store.deleteGroup(req.params.groupId);
  if (!removed) return res.status(404).json({ error: 'Group not found' });
  for (const p of removed.proxies) {
    if (p.type === 'backendproxy') {
      await firewall.deleteProxyRules(p);
    }
  }
  broadcast('groups_changed', {});
  res.json({ ok: true });
});

// Proxies inside a group
panelApp.post('/api/groups/:groupId/proxies', auth.requireAdmin, async (req, res) => {
  const group = store.getGroup(req.params.groupId);
  if (!group) return res.status(404).json({ error: 'Group not found' });

  const { name, type, host, publicHost, pluginPort, runningTcpPorts, runningUdpPorts } = req.body || {};
  if (!name || !String(name).trim()) {
    return res.status(400).json({ error: 'Proxy name is required' });
  }
  const port = parseInt(pluginPort, 10);
  if (!port || port < 1 || port > 65535) {
    return res.status(400).json({ error: 'Valid plugin port (1-65535) is required' });
  }
  if (type !== 'mainproxy' && type !== 'backendproxy') {
    return res.status(400).json({ error: 'Type must be mainproxy or backendproxy' });
  }
  if (type === 'mainproxy' && (!host || !String(host).trim())) {
    return res.status(400).json({ error: 'Machine IP is required for mainproxy' });
  }

  const proxy = store.createProxy({
    groupId: group.id,
    name,
    type,
    host: host || '0.0.0.0',
    publicHost: publicHost || '',
    pluginPort: port,
    runningTcpPorts,
    runningUdpPorts,
  });

  if (proxy.type === 'backendproxy') {
    try {
      await firewall.syncProxyRules(proxy);
      logAndBroadcast(
        group.id,
        'FW',
        'RULES',
        `Firewall rules synced for ${proxy.name} (TCP: ${(proxy.runningTcpPorts || []).join(',') || 'none'} | UDP: ${(proxy.runningUdpPorts || []).join(',') || 'none'}) [${firewall.getDriver()}]`
      );
    } catch (err) {
      logAndBroadcast(group.id, 'ERROR', 'FW_ERR', `Rule sync failed for ${proxy.name}: ${err.message}`);
    }
  }

  logAndBroadcast(
    group.id,
    'SUCCESS',
    'PROXY',
    `Created ${proxy.type} "${proxy.name}" (${proxy.host}:${proxy.pluginPort})`
  );
  broadcastGroupSnapshot(group.id);
  res.status(201).json({ proxy });
});

panelApp.put('/api/proxies/:proxyId', auth.requireAdmin, async (req, res) => {
  const proxy = store.updateProxy(req.params.proxyId, req.body || {});
  if (!proxy) return res.status(404).json({ error: 'Proxy not found' });
  if (proxy.type === 'backendproxy') {
    try {
      await firewall.syncProxyRules(proxy);
    } catch (err) {
      logAndBroadcast(proxy.groupId, 'ERROR', 'FW_ERR', `Rule resync failed for ${proxy.name}: ${err.message}`);
    }
  }
  logAndBroadcast(proxy.groupId, 'INFO', 'PROXY', `Updated ${proxy.type} "${proxy.name}"`);
  broadcastGroupSnapshot(proxy.groupId);
  res.json({ proxy });
});

panelApp.post('/api/proxies/:proxyId/regenerate-secret', auth.requireAdmin, (req, res) => {
  const proxy = store.regenerateProxySecret(req.params.proxyId);
  if (!proxy) return res.status(404).json({ error: 'Proxy not found' });
  store.setProxyOffline(proxy.id);
  logAndBroadcast(proxy.groupId, 'WARN', 'SECRET', `Regenerated secret for "${proxy.name}"`);
  broadcastGroupSnapshot(proxy.groupId);
  res.json({ proxy });
});

panelApp.delete('/api/proxies/:proxyId', auth.requireAdmin, async (req, res) => {
  const proxy = store.deleteProxy(req.params.proxyId);
  if (!proxy) return res.status(404).json({ error: 'Proxy not found' });
  if (proxy.type === 'backendproxy') {
    await firewall.deleteProxyRules(proxy);
  }
  logAndBroadcast(proxy.groupId, 'WARN', 'PROXY', `Deleted ${proxy.type} "${proxy.name}"`);
  broadcastGroupSnapshot(proxy.groupId);
  res.json({ ok: true });
});

// Manual unwhitelist from panel UI
panelApp.post('/api/groups/:groupId/whitelist/remove', auth.requireAdmin, async (req, res) => {
  const { ip, uuid, username } = req.body || {};
  const group = store.getGroup(req.params.groupId);
  if (!group) return res.status(404).json({ error: 'Group not found' });
  const entries = store.listWhitelistEntries(group.id).filter(
    (e) => (uuid && e.uuid === String(uuid).toLowerCase()) || (ip && e.ip === ip)
  );
  for (const e of entries) {
    store.removeWhitelistSession(group.id, e.proxyId, e.uuid);
  }
  if (ip) {
    await kernelRemoveForGroupIfUnused(group.id, ip, username || 'manual', uuid || '-', { name: 'ADMIN_PANEL' });
  }
  broadcastGroupSnapshot(group.id);
  res.json({ ok: true, removed: entries.length });
});

// Permanent Block (IP + UID + Username)
panelApp.post('/api/groups/:groupId/blocked', auth.requireAdmin, async (req, res) => {
  const group = store.getGroup(req.params.groupId);
  if (!group) return res.status(404).json({ error: 'Group not found' });

  const { username, uuid, ip, reason } = req.body || {};
  if (!username && !uuid && !ip) {
    return res.status(400).json({ error: 'Provide at least one of username, uuid, or ip' });
  }
  const norm = ip ? normalizeIp(ip) : null;
  if (ip && !norm) {
    return res.status(400).json({ error: 'Invalid IP address' });
  }

  const entry = store.addBlocked({
    groupId: group.id,
    username,
    uuid,
    ip: norm ? norm.ip : '',
    reason,
  });

  // Remove any active whitelist sessions matching this blocked entry
  const sessions = store.listWhitelistEntries(group.id).filter(
    (e) =>
      (entry.ip && e.ip === entry.ip) ||
      (entry.uuid && e.uuid === entry.uuid) ||
      (entry.username && e.username.toLowerCase() === entry.username.toLowerCase())
  );
  for (const s of sessions) {
    store.removeWhitelistSession(group.id, s.proxyId, s.uuid);
  }

  // Apply permanent kernel block on all backendproxy running ports in this group
  if (entry.ip) {
    const backends = store.listProxiesByGroup(group.id).filter((p) => p.type === 'backendproxy');
    for (const b of backends) {
      try {
        const fwRes = await firewall.blockIpPermanent(b, entry.ip);
        logAndBroadcast(
          group.id,
          'ERROR',
          'PERM_BLOCK',
          `BLOCKED IP ${entry.ip} | UID ${entry.uuid || '-'} | USER ${entry.username || '-'} on ${b.name} [${fwRes.driver}] (${entry.reason})`
        );
      } catch (err) {
        logAndBroadcast(group.id, 'ERROR', 'FW_ERR', `Permanent block failed for ${entry.ip} on ${b.name}: ${err.message}`);
      }
    }
  } else {
    logAndBroadcast(
      group.id,
      'ERROR',
      'PERM_BLOCK',
      `BLOCKED UID ${entry.uuid || '-'} | USER ${entry.username || '-'} (${entry.reason})`
    );
  }

  broadcastGroupSnapshot(group.id);
  res.status(201).json({ entry });
});

panelApp.delete('/api/groups/:groupId/blocked/:blockId', auth.requireAdmin, async (req, res) => {
  const group = store.getGroup(req.params.groupId);
  if (!group) return res.status(404).json({ error: 'Group not found' });

  const removed = store.removeBlocked(group.id, req.params.blockId);
  if (!removed) return res.status(404).json({ error: 'Blocked entry not found' });

  if (removed.ip) {
    const backends = store.listProxiesByGroup(group.id).filter((p) => p.type === 'backendproxy');
    for (const b of backends) {
      try {
        await firewall.unblockIpPermanent(b, removed.ip);
      } catch {
        // ignore
      }
    }
  }

  logAndBroadcast(
    group.id,
    'SUCCESS',
    'UNBLOCK',
    `UNBLOCKED IP ${removed.ip || '-'} | UID ${removed.uuid || '-'} | USER ${removed.username || '-'}`
  );
  broadcastGroupSnapshot(group.id);
  res.json({ ok: true });
});

// Clear logs
panelApp.post('/api/groups/:groupId/logs/clear', auth.requireAdmin, (req, res) => {
  const group = store.getGroup(req.params.groupId);
  if (!group) return res.status(404).json({ error: 'Group not found' });
  logAndBroadcast(group.id, 'INFO', 'CONSOLE', 'Console marker added by admin');
  res.json({ ok: true });
});

// =========================================================================
// ATTACK PROTECTION API (Dedicated section — strictly scoped to user ports)
// =========================================================================
panelApp.get('/api/attack/overview', auth.requireAdmin, (req, res) => {
  const range = String(req.query.range || '12h');
  res.json(attackEngine.getOverview(range));
});

panelApp.get('/api/attack/metrics', auth.requireAdmin, (req, res) => {
  const range = String(req.query.range || '12h');
  res.json(attackEngine.getMetricsForRange(range));
});

panelApp.post('/api/attack/rules', auth.requireAdmin, async (req, res) => {
  try {
    const rule = await attackEngine.addRule(req.body || {});
    broadcast('attack_snapshot', attackEngine.getOverview('12h'));
    res.status(201).json({ rule });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

panelApp.put('/api/attack/rules/:ruleId', auth.requireAdmin, async (req, res) => {
  try {
    const rule = await attackEngine.updateRule(req.params.ruleId, req.body || {});
    if (!rule) return res.status(404).json({ error: 'Rule not found' });
    broadcast('attack_snapshot', attackEngine.getOverview('12h'));
    res.json({ rule });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

panelApp.delete('/api/attack/rules/:ruleId', auth.requireAdmin, async (req, res) => {
  const removed = await attackEngine.deleteRule(req.params.ruleId);
  if (!removed) return res.status(404).json({ error: 'Rule not found' });
  broadcast('attack_snapshot', attackEngine.getOverview('12h'));
  res.json({ ok: true });
});

panelApp.post('/api/attack/whitelist', auth.requireAdmin, async (req, res) => {
  try {
    const entry = await attackEngine.addWhitelistIp(req.body || {});
    broadcast('attack_snapshot', attackEngine.getOverview('12h'));
    res.status(201).json({ entry });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

panelApp.delete('/api/attack/whitelist/:wlId', auth.requireAdmin, async (req, res) => {
  const removed = await attackEngine.removeWhitelistIp(req.params.wlId);
  if (!removed) return res.status(404).json({ error: 'Whitelist entry not found' });
  broadcast('attack_snapshot', attackEngine.getOverview('12h'));
  res.json({ ok: true });
});

panelApp.post('/api/attack/whitelist-asn', auth.requireAdmin, async (req, res) => {
  try {
    const entry = await attackEngine.addWhitelistAsn(req.body || {});
    broadcast('attack_snapshot', attackEngine.getOverview('12h'));
    res.status(201).json({ entry });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

panelApp.delete('/api/attack/whitelist-asn/:asnId', auth.requireAdmin, async (req, res) => {
  const removed = await attackEngine.removeWhitelistAsn(req.params.asnId);
  if (!removed) return res.status(404).json({ error: 'ASN whitelist entry not found' });
  broadcast('attack_snapshot', attackEngine.getOverview('12h'));
  res.json({ ok: true });
});

panelApp.post('/api/attack/block', auth.requireAdmin, async (req, res) => {
  try {
    const entry = await attackEngine.manualBlockIp(req.body || {});
    broadcast('attack_snapshot', attackEngine.getOverview('12h'));
    res.status(201).json({ entry });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

panelApp.delete('/api/attack/blocked/:blockId', auth.requireAdmin, async (req, res) => {
  const removed = await attackEngine.unblockIp(req.params.blockId);
  if (!removed) return res.status(404).json({ error: 'Blocked IP not found' });
  broadcast('attack_snapshot', attackEngine.getOverview('12h'));
  res.json({ ok: true });
});

panelApp.post('/api/attack/blocked/clear-expired', auth.requireAdmin, async (_req, res) => {
  const result = await attackEngine.clearInactiveBlocks();
  broadcast('attack_snapshot', attackEngine.getOverview('12h'));
  res.json({ ok: true, ...result });
});

// Fallback SPA
panelApp.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const panelServer = http.createServer(panelApp);
const wss = new WebSocketServer({ server: panelServer, path: '/ws' });

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const token = url.searchParams.get('token');
  const user = auth.verifyWsToken(token);
  if (!user) {
    ws.close(4001, 'Unauthorized');
    return;
  }
  adminClients.add(ws);
  ws.send(JSON.stringify({ event: 'connected', data: { firewallDriver: firewall.getDriver() }, ts: Date.now() }));
  ws.on('close', () => adminClients.delete(ws));
});

// =========================================================================
// 2. DEDICATED PLUGIN CONNECTOR SERVER (PLUGIN_PORT from .env)
// =========================================================================
const pluginApp = express();
pluginApp.use(express.json({ limit: '2mb' }));

function requirePluginAuth(req, res, next) {
  const secret = req.headers['x-shield-secret'] || req.body?.secret || '';
  const proxy = store.getProxyBySecret(String(secret));
  if (!proxy) {
    return res.status(401).json({ error: 'Invalid proxy secret' });
  }
  req.proxy = proxy;
  req.remoteIp = normalizeIp(req.socket.remoteAddress)?.ip || req.socket.remoteAddress;
  return next();
}

// Initial link / handshake from Velocity plugin
pluginApp.post('/v1/plugin/link', requirePluginAuth, async (req, res) => {
  const proxy = req.proxy;
  const { version, pluginPort, proxyType } = req.body || {};

  // Update status online
  const { wasOnline } = store.setProxyOnline(proxy.id, {
    remoteIp: req.remoteIp,
    version: version || 'unknown',
    playerCount: 0,
  });

  // Sync firewall rules if backendproxy
  if (proxy.type === 'backendproxy') {
    try {
      await firewall.syncProxyRules(proxy);
    } catch (err) {
      logAndBroadcast(proxy.groupId, 'ERROR', 'FW_ERR', `Firewall sync error for ${proxy.name}: ${err.message}`);
    }
  }

  if (!wasOnline) {
    logAndBroadcast(
      proxy.groupId,
      'SUCCESS',
      'LINKED',
      `Proxy "${proxy.name}" (${proxy.type}) CONNECTED from ${req.remoteIp} (pluginPort=${pluginPort || proxy.pluginPort})`
    );
  }

  if (proxyType && proxyType !== proxy.type) {
    logAndBroadcast(
      proxy.groupId,
      'WARN',
      'MISMATCH',
      `Proxy "${proxy.name}" reported proxy-type="${proxyType}" but panel is configured as "${proxy.type}"`
    );
  }

  broadcastGroupSnapshot(proxy.groupId);
  return res.json({
    ok: true,
    firewallDriver: firewall.getDriver(),
    ...buildPeersForProxy(proxy),
  });
});

// Live connected players per proxy (for instant cross-proxy online check — never blocked by peer firewall)
// Map<proxyId, Map<playerKey, lastJoinMs>> so a heartbeat during LoginEvent never wipes a just-joined player!
const liveOnlineByProxy = new Map();
const RECENT_JOIN_PROTECT_MS = 25000;

function ensureOnlineMap(proxyId) {
  if (!liveOnlineByProxy.has(proxyId)) liveOnlineByProxy.set(proxyId, new Map());
  return liveOnlineByProxy.get(proxyId);
}

function updateLiveOnline(proxyId, playersList) {
  const prev = ensureOnlineMap(proxyId);
  const next = new Map();
  const now = Date.now();
  const inHeartbeat = new Set();

  if (Array.isArray(playersList)) {
    for (const p of playersList) {
      if (!p) continue;
      if (p.username) {
        const k = `u:${String(p.username).trim().toLowerCase()}`;
        next.set(k, now);
        inHeartbeat.add(k);
      }
      if (p.uuid) {
        const k = `id:${String(p.uuid).trim().toLowerCase()}`;
        next.set(k, now);
        inHeartbeat.add(k);
      }
    }
  }

  // Keep very recent presence=join entries that may still be in LoginEvent/Configuration phase
  for (const [key, ts] of prev.entries()) {
    if (!inHeartbeat.has(key) && now - ts < RECENT_JOIN_PROTECT_MS) {
      next.set(key, ts);
    }
  }
  liveOnlineByProxy.set(proxyId, next);
}

function hasRecentTransferToken(groupId, username, uuid) {
  const now = Date.now();
  const uLower = String(username || '').trim().toLowerCase();
  const idLower = String(uuid || '').trim().toLowerCase();
  for (const info of transferTokens.values()) {
    if (now >= info.expiresAt || info.groupId !== groupId) continue;
    const uMatch = uLower && info.username && info.username.toLowerCase() === uLower;
    const idMatch = idLower && info.uuid === idLower;
    if (uMatch || idMatch) return true;
  }
  return false;
}

// Heartbeat from Velocity plugin (returns fresh peer list + keeps status green)
pluginApp.post('/v1/plugin/heartbeat', requirePluginAuth, async (req, res) => {
  const proxy = req.proxy;
  const { playerCount, activePlayers, onlinePlayers } = req.body || {};

  store.setProxyOnline(proxy.id, {
    remoteIp: req.remoteIp,
    playerCount: typeof playerCount === 'number' ? playerCount : 0,
  });

  if (Array.isArray(onlinePlayers)) {
    updateLiveOnline(proxy.id, onlinePlayers);
  }

  // Refresh kernel timeouts for active IPs so agent/nftables timeout never drops online players
  if (Array.isArray(activePlayers)) {
    const seenKeys = new Set();
    for (const p of activePlayers) {
      if (!p || !p.uuid || !p.ip) continue;
      const norm = normalizeIp(p.ip);
      if (!norm) continue;
      const { session } = store.upsertWhitelistSession(proxy.groupId, {
        proxyId: proxy.id,
        proxyName: proxy.name,
        proxyType: proxy.type,
        uuid: p.uuid,
        username: p.username || '',
        ip: norm.ip,
        state: p.state || 'ACTIVE',
      });
      seenKeys.add(session.key);
      if (proxy.type === 'backendproxy') {
        try {
          await firewall.allowIp(proxy, norm.ip);
        } catch {
          // ignore refresh errors
        }
      }
    }
    // Note: backendproxy explicitly calls /unwhitelist when both proxies confirm gone
  }

  broadcastGroupSnapshot(proxy.groupId);
  return res.json({
    ok: true,
    ...buildPeersForProxy(proxy),
  });
});

// Whitelist IP + UID (called by backendproxy when receiving player from mainproxy, or directly)
pluginApp.post('/v1/plugin/whitelist', requirePluginAuth, async (req, res) => {
  const proxy = req.proxy;
  const { ip, uuid, username, state } = req.body || {};
  const norm = normalizeIp(ip);
  if (!norm || !uuid) {
    return res.status(400).json({ error: 'Valid ip and uuid are required' });
  }

  const blocked = store.isBlocked(proxy.groupId, { ip: norm.ip, uuid, username });
  if (blocked) {
    logAndBroadcast(
      proxy.groupId,
      'ERROR',
      'BLOCKED_DENY',
      `Refused whitelist for permanently blocked entry: IP=${norm.ip} UID=${uuid} USER=${username || '-'}`
    );
    return res.status(403).json({ error: 'Permanently blocked', reason: blocked.reason });
  }

  const { isNew } = store.upsertWhitelistSession(proxy.groupId, {
    proxyId: proxy.id,
    proxyName: proxy.name,
    proxyType: proxy.type,
    uuid,
    username: username || '',
    ip: norm.ip,
    state: state || 'ACTIVE',
  });

  // Apply kernel whitelist on backend running port(s)
  if (proxy.type === 'backendproxy') {
    try {
      const fwRes = await firewall.allowIp(proxy, norm.ip);
      if (isNew) {
        logAndBroadcast(
          proxy.groupId,
          'FW',
          'WHITELIST',
          `IP ${norm.ip} | UID ${uuid} | USER ${username || '-'} -> ALLOWED on ${proxy.name} [${fwRes.driver}]`
        );
      }
    } catch (err) {
      logAndBroadcast(proxy.groupId, 'ERROR', 'FW_ERR', `Allow failed for ${norm.ip} on ${proxy.name}: ${err.message}`);
      return res.status(500).json({ error: err.message });
    }
  } else {
    await kernelAllowForGroup(proxy.groupId, norm.ip, username || '-', uuid, proxy);
  }

  broadcastGroupSnapshot(proxy.groupId);
  return res.json({ ok: true, ip: norm.ip, uuid, username: username || '' });
});

// =========================================================================
// Single-Use Transfer Tokens (Layer 3: blocks same-IP / CGNAT OP spoofing)
// =========================================================================
const transferTokens = new Map(); // token -> { groupId, uuid, username, ip, expiresAt }

function isPrivateOrLoopbackIp(ip) {
  if (!ip) return false;
  if (ip === '127.0.0.1' || ip === '::1') return true;
  if (ip.startsWith('10.') || ip.startsWith('192.168.')) return true;
  if (ip.startsWith('172.')) {
    const second = parseInt(ip.split('.')[1], 10);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

setInterval(() => {
  const now = Date.now();
  for (const [tok, info] of transferTokens.entries()) {
    if (now >= info.expiresAt) transferTokens.delete(tok);
  }
}, 10000);

// Store a single-use cryptographic transfer token from mainproxy (TTL default 15s)
pluginApp.post('/v1/plugin/transfer-token', requirePluginAuth, async (req, res) => {
  const proxy = req.proxy;
  const { token, uuid, username, ip, ttlSeconds } = req.body || {};
  const norm = normalizeIp(ip);
  if (!token || typeof token !== 'string' || token.length < 16 || !norm || !uuid) {
    return res.status(400).json({ error: 'Valid token, ip, and uuid are required' });
  }

  const blocked = store.isBlocked(proxy.groupId, { ip: norm.ip, uuid, username });
  if (blocked) {
    logAndBroadcast(
      proxy.groupId,
      'ERROR',
      'BLOCKED_DENY',
      `Refused transfer token for permanently blocked entry: IP=${norm.ip} UID=${uuid} USER=${username || '-'}`
    );
    return res.status(403).json({ error: 'Permanently blocked', reason: blocked.reason });
  }

  const ttlMs = Math.min(60, Math.max(5, parseInt(ttlSeconds, 10) || 15)) * 1000;
  transferTokens.set(token, {
    groupId: proxy.groupId,
    uuid: String(uuid).toLowerCase(),
    username: String(username || ''),
    ip: norm.ip,
    expiresAt: Date.now() + ttlMs,
  });

  // Also ensure whitelist & kernel allowlist are active immediately
  store.upsertWhitelistSession(proxy.groupId, {
    proxyId: proxy.id,
    proxyName: proxy.name,
    proxyType: proxy.type,
    uuid,
    username: username || '',
    ip: norm.ip,
    state: 'ACTIVE',
  });
  if (proxy.type !== 'backendproxy') {
    await kernelAllowForGroup(proxy.groupId, norm.ip, username || '-', uuid, proxy);
  }
  broadcastGroupSnapshot(proxy.groupId);
  return res.json({ ok: true, ttlSeconds: Math.round(ttlMs / 1000) });
});

// Verify if (ip + username/uuid [+ optional single-use cookie token]) is allowed in the group.
// Strict Layer 1: public IPs MUST exactly match the whitelisted IP (no cross-IP username spoofing!).
pluginApp.get('/v1/plugin/verify', requirePluginAuth, (req, res) => {
  const proxy = req.proxy;
  const norm = normalizeIp(req.query.ip || '');
  const username = String(req.query.username || '').trim().toLowerCase();
  const uuid = String(req.query.uuid || '').trim().toLowerCase();
  const token = String(req.query.token || '').trim();

  if (!norm) {
    return res.json({ ok: true, allowed: false, reason: 'invalid_ip' });
  }

  if (store.isBlocked(proxy.groupId, { ip: norm.ip, uuid, username })) {
    return res.json({ ok: true, allowed: false, reason: 'permanently_blocked' });
  }

  const privateIp = isPrivateOrLoopbackIp(norm.ip);

  // Layer 3: One-time transfer token check (if provided)
  if (token) {
    const info = transferTokens.get(token);
    if (!info || Date.now() >= info.expiresAt || info.groupId !== proxy.groupId) {
      return res.json({ ok: true, allowed: false, reason: 'invalid_or_expired_token' });
    }
    const userMatch = username && info.username.toLowerCase() === username;
    const uuidMatch = uuid && info.uuid === uuid;
    const ipMatch = privateIp || info.ip === norm.ip;
    if (!((userMatch || uuidMatch) && ipMatch)) {
      return res.json({ ok: true, allowed: false, reason: 'token_mismatch' });
    }
    // Single-use: consume immediately
    transferTokens.delete(token);
    return res.json({
      ok: true,
      allowed: true,
      via: 'cookie_token',
      entry: { uuid: info.uuid, username: info.username, ip: info.ip, state: 'ACTIVE' },
    });
  }

  // Layer 1: Strict IP + (username or uuid) match.
  // Username-only fallback is STRICTLY restricted to private Docker/NAT bridge IPs.
  const entries = store.listWhitelistEntries(proxy.groupId);
  for (const e of entries) {
    const userMatch = username && String(e.username || '').toLowerCase() === username;
    const uuidMatch = uuid && String(e.uuid || '').toLowerCase() === uuid;
    if (!(userMatch || uuidMatch)) continue;

    if (e.ip === norm.ip || privateIp) {
      return res.json({
        ok: true,
        allowed: true,
        via: e.ip === norm.ip ? 'strict_ip_user' : 'private_nat_user',
        entry: { uuid: e.uuid, username: e.username, ip: e.ip, state: e.state },
      });
    }
  }

  return res.json({ ok: true, allowed: false, reason: 'not_whitelisted' });
});

// Unwhitelist IP + UID (only removes from kernel when no active session shares the IP)
pluginApp.post('/v1/plugin/unwhitelist', requirePluginAuth, async (req, res) => {
  const proxy = req.proxy;
  const { ip, uuid, username, reason } = req.body || {};
  const norm = normalizeIp(ip);

  if (uuid) {
    store.removeWhitelistSession(proxy.groupId, proxy.id, uuid);
  }

  if (norm) {
    await kernelRemoveForGroupIfUnused(
      proxy.groupId,
      norm.ip,
      username || '-',
      uuid || '-',
      { name: reason ? `${proxy.name} (${reason})` : proxy.name }
    );
  }

  broadcastGroupSnapshot(proxy.groupId);
  return res.json({ ok: true });
});

// Plugin can push custom console log lines (e.g. DENY, GRACE, SYNC)
pluginApp.post('/v1/plugin/log', requirePluginAuth, (req, res) => {
  const proxy = req.proxy;
  const { level, tag, message } = req.body || {};
  logAndBroadcast(proxy.groupId, level || 'INFO', tag || proxy.name.toUpperCase(), message || '');
  return res.json({ ok: true });
});

// Instant online/offline presence notifications from proxies
pluginApp.post('/v1/plugin/presence', requirePluginAuth, (req, res) => {
  const proxy = req.proxy;
  const { action, uuid, username } = req.body || {};
  const map = ensureOnlineMap(proxy.id);
  const now = Date.now();
  const uKey = username ? `u:${String(username).trim().toLowerCase()}` : null;
  const idKey = uuid ? `id:${String(uuid).trim().toLowerCase()}` : null;

  if (action === 'join') {
    const wasPresent = (uKey && map.has(uKey)) || (idKey && map.has(idKey));
    if (uKey) map.set(uKey, now);
    if (idKey) map.set(idKey, now);
    if (!wasPresent) {
      logAndBroadcast(proxy.groupId, 'INFO', 'PRESENCE', `JOIN ${username || uuid || '-'} on ${proxy.name} (${proxy.type})`);
    }
  } else if (action === 'leave') {
    const wasPresent = (uKey && map.has(uKey)) || (idKey && map.has(idKey));
    if (uKey) map.delete(uKey);
    if (idKey) map.delete(idKey);
    if (wasPresent) {
      logAndBroadcast(proxy.groupId, 'INFO', 'PRESENCE', `LEAVE ${username || uuid || '-'} from ${proxy.name} (${proxy.type})`);
    }
  }
  return res.json({ ok: true });
});

// Cross-proxy live online check (used by both mainproxy and backendproxy)
pluginApp.get('/v1/plugin/is-online', requirePluginAuth, (req, res) => {
  const proxy = req.proxy;
  const targetType = String(req.query.type || 'backendproxy').trim().toLowerCase();
  const username = String(req.query.username || '').trim().toLowerCase();
  const uuid = String(req.query.uuid || '').trim().toLowerCase();
  const uKey = username ? `u:${username}` : null;
  const idKey = uuid ? `id:${uuid}` : null;

  const transferPending = hasRecentTransferToken(proxy.groupId, username, uuid);
  const peers = store.listProxiesByGroup(proxy.groupId).filter((p) => p.id !== proxy.id && p.type === targetType);
  for (const peer of peers) {
    if (!peer.status?.online) continue;
    const map = liveOnlineByProxy.get(peer.id);
    if (!map) continue;
    if ((uKey && map.has(uKey)) || (idKey && map.has(idKey))) {
      return res.json({ ok: true, online: true, transferPending, proxyName: peer.name });
    }
  }
  return res.json({ ok: true, online: false, transferPending });
});

// Clean disconnect notice
pluginApp.post('/v1/plugin/disconnect', requirePluginAuth, (req, res) => {
  const proxy = req.proxy;
  liveOnlineByProxy.delete(proxy.id);
  const { wasOnline } = store.setProxyOffline(proxy.id);
  if (wasOnline) {
    logAndBroadcast(proxy.groupId, 'WARN', 'OFFLINE', `Proxy "${proxy.name}" (${proxy.type}) disconnected cleanly`);
  }
  broadcastGroupSnapshot(proxy.groupId);
  return res.json({ ok: true });
});

const pluginServer = http.createServer(pluginApp);

// =========================================================================
// Background Reaper: mark timed-out proxies offline
// =========================================================================
setInterval(() => {
  const now = Date.now();
  const timeoutMs = config.proxyTimeoutSeconds * 1000;
  for (const proxy of store.getAllProxies()) {
    const status = store.getProxyStatus(proxy.id);
    if (status.online && status.lastSeen && now - status.lastSeen > timeoutMs) {
      liveOnlineByProxy.delete(proxy.id);
      store.setProxyOffline(proxy.id);
      logAndBroadcast(
        proxy.groupId,
        'ERROR',
        'TIMEOUT',
        `Proxy "${proxy.name}" (${proxy.type}) marked OFFLINE (heartbeat timeout > ${config.proxyTimeoutSeconds}s)`
      );
      broadcastGroupSnapshot(proxy.groupId);
    }
  }
}, 5000);

// =========================================================================
// Start Both Servers
// =========================================================================
async function start() {
  const driver = await firewall.init();
  const atkDriver = await attackEngine.init({
    onUpdate: (summary) => broadcast('attack_tick', { ...summary, blockedIps: attackEngine.state.blockedIps.slice(0, 300) }),
    onEvent: (entry) => broadcast('attack_event', entry),
  });
  // Sync existing backendproxy firewall rules on boot
  for (const proxy of store.getAllProxies()) {
    if (proxy.type === 'backendproxy') {
      try {
        await firewall.syncProxyRules(proxy);
      } catch (err) {
        console.error(`[Firewall] Startup rule sync failed for ${proxy.name}:`, err.message);
      }
    }
  }

  panelServer.listen(config.panelPort, config.panelHost, () => {
    console.log('======================================================');
    console.log(`  Proxy-Transfer Shield Panel running!`);
    console.log(`  Web UI Port    : http://${config.panelHost}:${config.panelPort}`);
    console.log(`  Plugin API Port: http://${config.pluginHost}:${config.pluginPort}`);
    console.log(`  Firewall Driver: ${driver}`);
    console.log(`  Attack Shield  : ${atkDriver}`);
    if (driver === 'mock' && process.platform === 'linux') {
      console.log('  [WARNING] Running in MOCK mode! Ports are NOT blocked.');
      console.log('  [WARNING] Run with sudo/root and install nftables or ipset.');
    }
    console.log('======================================================');
  });

  pluginServer.listen(config.pluginPort, config.pluginHost);
}

start().catch((err) => {
  console.error('Fatal startup error:', err);
  process.exit(1);
});
