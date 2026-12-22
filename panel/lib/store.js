const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('./config');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function genId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function genSecret(bytes = 24) {
  return crypto.randomBytes(bytes).toString('hex');
}

function loadDb() {
  ensureDataDir();
  if (!fs.existsSync(DB_FILE)) {
    return { groups: [], proxies: [], blocked: [] };
  }
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      groups: Array.isArray(parsed.groups) ? parsed.groups : [],
      proxies: Array.isArray(parsed.proxies) ? parsed.proxies : [],
      blocked: Array.isArray(parsed.blocked) ? parsed.blocked : [],
    };
  } catch (err) {
    console.error('[Store] Failed to parse db.json, starting empty:', err.message);
    return { groups: [], proxies: [], blocked: [] };
  }
}

let db = loadDb();

// Runtime volatile state
const proxyStatus = new Map(); // proxyId -> { online, lastSeen, remoteIp, playerCount, version }
const whitelist = new Map();   // groupId -> Map<sessionKey, Session>
const groupLogs = new Map();   // groupId -> Array<LogEntry>

function saveDb() {
  ensureDataDir();
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmp, DB_FILE);
}

// --- Groups ---
function listGroups() {
  return db.groups.map((g) => ({
    ...g,
    proxies: listProxiesByGroup(g.id),
    stats: getGroupStats(g.id),
  }));
}

function getGroup(groupId) {
  return db.groups.find((g) => g.id === groupId) || null;
}

function createGroup(name, description = '') {
  const group = {
    id: genId('grp'),
    name: String(name || '').trim(),
    description: String(description || '').trim(),
    groupSecret: genSecret(24),
    createdAt: Date.now(),
  };
  db.groups.push(group);
  saveDb();
  return group;
}

function deleteGroup(groupId) {
  const idx = db.groups.findIndex((g) => g.id === groupId);
  if (idx === -1) return null;
  const [removed] = db.groups.splice(idx, 1);
  const removedProxies = db.proxies.filter((p) => p.groupId === groupId);
  db.proxies = db.proxies.filter((p) => p.groupId !== groupId);
  db.blocked = (db.blocked || []).filter((b) => b.groupId !== groupId);
  removedProxies.forEach((p) => proxyStatus.delete(p.id));
  whitelist.delete(groupId);
  groupLogs.delete(groupId);
  saveDb();
  return { group: removed, proxies: removedProxies };
}

// --- Proxies ---
function parsePorts(input) {
  if (!input) return [];
  if (Array.isArray(input)) {
    return [...new Set(input.map((v) => parseInt(v, 10)).filter((n) => n >= 1 && n <= 65535))];
  }
  return [
    ...new Set(
      String(input)
        .split(/[,\s]+/)
        .map((v) => parseInt(v.trim(), 10))
        .filter((n) => n >= 1 && n <= 65535)
    ),
  ];
}

function listProxiesByGroup(groupId) {
  return db.proxies
    .filter((p) => p.groupId === groupId)
    .map((p) => ({
      ...p,
      status: proxyStatus.get(p.id) || {
        online: false,
        lastSeen: null,
        remoteIp: null,
        playerCount: 0,
        version: null,
      },
    }));
}

function getAllProxies() {
  return db.proxies;
}

function getProxy(proxyId) {
  return db.proxies.find((p) => p.id === proxyId) || null;
}

function getProxyBySecret(secret) {
  if (!secret || typeof secret !== 'string') return null;
  return db.proxies.find((p) => {
    const a = Buffer.from(p.secret);
    const b = Buffer.from(secret);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }) || null;
}

function createProxy({ groupId, name, type, host, publicHost, pluginPort, runningTcpPorts, runningUdpPorts }) {
  const normalizedType = type === 'backendproxy' ? 'backendproxy' : 'mainproxy';
  const proxy = {
    id: genId('prx'),
    groupId,
    name: String(name || '').trim(),
    type: normalizedType,
    host: String(host || (normalizedType === 'backendproxy' ? '0.0.0.0' : '')).trim(),
    publicHost: String(publicHost || '').trim(), // optional real IP for remote mainproxy to reach backendproxy when host is 0.0.0.0
    pluginPort: parseInt(pluginPort, 10),
    runningTcpPorts: normalizedType === 'backendproxy' ? parsePorts(runningTcpPorts) : [],
    runningUdpPorts: normalizedType === 'backendproxy' ? parsePorts(runningUdpPorts) : [],
    secret: genSecret(24),
    createdAt: Date.now(),
  };
  db.proxies.push(proxy);
  saveDb();
  return proxy;
}

function updateProxy(proxyId, patch) {
  const proxy = getProxy(proxyId);
  if (!proxy) return null;
  if (patch.name !== undefined) proxy.name = String(patch.name).trim();
  if (patch.host !== undefined) proxy.host = String(patch.host).trim();
  if (patch.publicHost !== undefined) proxy.publicHost = String(patch.publicHost).trim();
  if (patch.pluginPort !== undefined) {
    const port = parseInt(patch.pluginPort, 10);
    if (port >= 1 && port <= 65535) proxy.pluginPort = port;
  }
  if (proxy.type === 'backendproxy') {
    if (patch.runningTcpPorts !== undefined) proxy.runningTcpPorts = parsePorts(patch.runningTcpPorts);
    if (patch.runningUdpPorts !== undefined) proxy.runningUdpPorts = parsePorts(patch.runningUdpPorts);
  }
  saveDb();
  return proxy;
}

function deleteProxy(proxyId) {
  const idx = db.proxies.findIndex((p) => p.id === proxyId);
  if (idx === -1) return null;
  const [removed] = db.proxies.splice(idx, 1);
  proxyStatus.delete(proxyId);
  // Remove sessions owned by this proxy
  const groupMap = whitelist.get(removed.groupId);
  if (groupMap) {
    for (const [key, entry] of groupMap.entries()) {
      if (entry.proxyId === proxyId) {
        groupMap.delete(key);
      }
    }
  }
  saveDb();
  return removed;
}

function regenerateProxySecret(proxyId) {
  const proxy = getProxy(proxyId);
  if (!proxy) return null;
  proxy.secret = genSecret(24);
  saveDb();
  return proxy;
}

function setProxyOnline(proxyId, info = {}) {
  const prev = proxyStatus.get(proxyId) || {};
  const next = {
    online: true,
    lastSeen: Date.now(),
    remoteIp: info.remoteIp || prev.remoteIp || null,
    playerCount: typeof info.playerCount === 'number' ? info.playerCount : (prev.playerCount || 0),
    version: info.version || prev.version || null,
  };
  proxyStatus.set(proxyId, next);
  return { wasOnline: Boolean(prev.online), status: next };
}

function setProxyOffline(proxyId) {
  const prev = proxyStatus.get(proxyId) || {};
  const next = {
    online: false,
    lastSeen: prev.lastSeen || Date.now(),
    remoteIp: prev.remoteIp || null,
    playerCount: 0,
    version: prev.version || null,
  };
  proxyStatus.set(proxyId, next);
  return { wasOnline: Boolean(prev.online), status: next };
}

function getProxyStatus(proxyId) {
  return proxyStatus.get(proxyId) || {
    online: false,
    lastSeen: null,
    remoteIp: null,
    playerCount: 0,
    version: null,
  };
}

// --- Whitelist Sessions ---
function getGroupWhitelistMap(groupId) {
  if (!whitelist.has(groupId)) {
    whitelist.set(groupId, new Map());
  }
  return whitelist.get(groupId);
}

function upsertWhitelistSession(groupId, entry) {
  const map = getGroupWhitelistMap(groupId);
  const key = `${entry.proxyId}:${String(entry.uuid).toLowerCase()}`;
  const now = Date.now();
  const prev = map.get(key);
  const session = {
    key,
    uuid: String(entry.uuid).toLowerCase(),
    username: String(entry.username || ''),
    ip: String(entry.ip || ''),
    proxyId: entry.proxyId,
    proxyName: entry.proxyName || '',
    proxyType: entry.proxyType || '',
    state: entry.state || 'ACTIVE',
    linkedAt: prev ? prev.linkedAt : now,
    lastSeen: now,
    graceUntil: entry.graceUntil || null,
  };
  map.set(key, session);
  return { isNew: !prev, session };
}

function removeWhitelistSession(groupId, proxyId, uuid) {
  const map = whitelist.get(groupId);
  if (!map) return null;
  const key = `${proxyId}:${String(uuid).toLowerCase()}`;
  const existing = map.get(key) || null;
  if (existing) {
    map.delete(key);
  }
  return existing;
}

function listWhitelistEntries(groupId) {
  const map = whitelist.get(groupId);
  if (!map) return [];
  return Array.from(map.values()).sort((a, b) => b.lastSeen - a.lastSeen);
}

function getUniqueWhitelistedPlayers(groupId) {
  const entries = listWhitelistEntries(groupId);
  const byUuid = new Map();
  for (const e of entries) {
    const existing = byUuid.get(e.uuid);
    if (!existing) {
      byUuid.set(e.uuid, {
        uuid: e.uuid,
        username: e.username,
        ip: e.ip,
        sources: [e.proxyName || e.proxyType],
        state: e.state,
        linkedAt: e.linkedAt,
        lastSeen: e.lastSeen,
      });
    } else {
      const label = e.proxyName || e.proxyType;
      if (!existing.sources.includes(label)) existing.sources.push(label);
      if (e.state === 'ACTIVE') existing.state = 'ACTIVE';
      if (e.lastSeen > existing.lastSeen) existing.lastSeen = e.lastSeen;
    }
  }
  return Array.from(byUuid.values());
}

function countSessionsByIp(groupId, ip) {
  const map = whitelist.get(groupId);
  if (!map) return 0;
  let count = 0;
  for (const entry of map.values()) {
    if (entry.ip === ip) count++;
  }
  return count;
}

function getGroupStats(groupId) {
  const proxies = listProxiesByGroup(groupId);
  const onlineProxies = proxies.filter((p) => p.status.online).length;
  const players = getUniqueWhitelistedPlayers(groupId);
  const uniqueIps = new Set(players.map((p) => p.ip).filter(Boolean));
  return {
    totalProxies: proxies.length,
    onlineProxies,
    whitelistedPlayers: players.length,
    whitelistedIps: uniqueIps.size,
  };
}

// --- Console Logs ---
function addGroupLog(groupId, level, tag, message) {
  if (!groupLogs.has(groupId)) {
    groupLogs.set(groupId, []);
  }
  const arr = groupLogs.get(groupId);
  const entry = {
    ts: Date.now(),
    level: level || 'INFO', // INFO | SUCCESS | WARN | ERROR | FW
    tag: tag || 'SYSTEM',
    message: String(message || ''),
  };
  arr.push(entry);
  if (arr.length > config.maxLogsPerGroup) {
    arr.splice(0, arr.length - config.maxLogsPerGroup);
  }
  return entry;
}

function getGroupLogs(groupId, limit = 200) {
  const arr = groupLogs.get(groupId) || [];
  return arr.slice(-limit);
}

// --- Permanent Blocklist ---
function listBlocked(groupId) {
  if (!Array.isArray(db.blocked)) db.blocked = [];
  return db.blocked
    .filter((b) => b.groupId === groupId)
    .sort((a, b) => b.blockedAt - a.blockedAt);
}

function addBlocked({ groupId, username, uuid, ip, reason }) {
  if (!Array.isArray(db.blocked)) db.blocked = [];
  const entry = {
    id: genId('blk'),
    groupId,
    username: String(username || '').trim(),
    uuid: String(uuid || '').trim().toLowerCase(),
    ip: String(ip || '').trim(),
    reason: String(reason || 'Permanently blocked by admin').trim(),
    blockedAt: Date.now(),
    permanent: true,
  };
  const exists = db.blocked.find(
    (b) =>
      b.groupId === groupId &&
      ((entry.ip && b.ip === entry.ip) ||
        (entry.uuid && b.uuid === entry.uuid) ||
        (entry.username && b.username.toLowerCase() === entry.username.toLowerCase()))
  );
  if (exists) {
    if (entry.username) exists.username = entry.username;
    if (entry.uuid) exists.uuid = entry.uuid;
    if (entry.ip) exists.ip = entry.ip;
    if (reason) exists.reason = entry.reason;
    exists.blockedAt = Date.now();
    saveDb();
    return exists;
  }
  db.blocked.push(entry);
  saveDb();
  return entry;
}

function removeBlocked(groupId, blockId) {
  if (!Array.isArray(db.blocked)) db.blocked = [];
  const idx = db.blocked.findIndex((b) => b.groupId === groupId && b.id === blockId);
  if (idx === -1) return null;
  const [removed] = db.blocked.splice(idx, 1);
  saveDb();
  return removed;
}

function isBlocked(groupId, { ip, uuid, username }) {
  if (!Array.isArray(db.blocked)) return null;
  const uLower = String(username || '').trim().toLowerCase();
  const idLower = String(uuid || '').trim().toLowerCase();
  const ipStr = String(ip || '').trim();
  return (
    db.blocked.find(
      (b) =>
        b.groupId === groupId &&
        ((ipStr && b.ip && b.ip === ipStr) ||
          (idLower && b.uuid && b.uuid === idLower) ||
          (uLower && b.username && b.username.toLowerCase() === uLower))
    ) || null
  );
}

module.exports = {
  listGroups,
  getGroup,
  createGroup,
  deleteGroup,
  listProxiesByGroup,
  getAllProxies,
  getProxy,
  getProxyBySecret,
  createProxy,
  updateProxy,
  deleteProxy,
  regenerateProxySecret,
  setProxyOnline,
  setProxyOffline,
  getProxyStatus,
  upsertWhitelistSession,
  removeWhitelistSession,
  listWhitelistEntries,
  getUniqueWhitelistedPlayers,
  countSessionsByIp,
  getGroupStats,
  addGroupLog,
  getGroupLogs,
  listBlocked,
  addBlocked,
  removeBlocked,
  isBlocked,
};
