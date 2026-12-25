const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const net = require('net');
const { execFile } = require('child_process');
const crypto = require('crypto');
const config = require('./config');
const { normalizeIp } = require('./firewall');

const DATA_DIR = path.join(__dirname, '..', 'data');
const STATE_FILE = path.join(DATA_DIR, 'attack_state.json');
const GEO_FILE = path.join(DATA_DIR, 'geo_cache.json');
const METRICS_FILE = path.join(DATA_DIR, 'attack_metrics.json');

const TABLE_NAME = 'proxy_shield_attack';

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function runCmd(cmd, args, timeout = 8000) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout }, (err, stdout, stderr) => {
      if (err) return reject(new Error(`${cmd} ${args.join(' ')} failed: ${(stderr || err.message || '').trim()}`));
      resolve(String(stdout || '').trim());
    });
  });
}

function safeWriteJson(file, data) {
  try {
    ensureDataDir();
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data), 'utf8');
    fs.renameSync(tmp, file);
  } catch {
    // ignore disk errors
  }
}

function safeReadJson(file, fallback) {
  try {
    if (!fs.existsSync(file)) return fallback;
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

function sanitizeId(id) {
  return String(id || '').replace(/[^a-zA-Z0-9_]/g, '').slice(0, 18);
}

/**
 * Parses single ports and ranges like:
 *  "25565" -> [{ start: 25565, end: 25565, label: "25565" }]
 *  "19132-19140, 25565" -> [{ start: 19132, end: 19140, label: "19132-19140" }, { start: 25565, end: 25565, label: "25565" }]
 */
function parsePortSpec(spec) {
  const ranges = [];
  const raw = String(spec || '').trim();
  if (!raw) return ranges;

  for (const part of raw.split(/[,\s]+/)) {
    const p = part.trim();
    if (!p) continue;
    const m = p.match(/^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/);
    if (!m) continue;
    let a = parseInt(m[1], 10);
    let b = m[2] ? parseInt(m[2], 10) : a;
    if (a < 1 || a > 65535 || b < 1 || b > 65535) continue;
    if (a > b) [a, b] = [b, a];
    ranges.push({
      start: a,
      end: b,
      nft: a === b ? String(a) : `${a}-${b}`,
      label: a === b ? String(a) : `${a}-${b}`,
    });
  }
  return ranges;
}

function isPrivateIp(ip) {
  if (!ip) return true;
  if (ip === '127.0.0.1' || ip === '::1') return true;
  if (ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true;
  if (ip.startsWith('172.')) {
    const s = parseInt(ip.split('.')[1], 10);
    if (s >= 16 && s <= 31) return true;
  }
  const low = ip.toLowerCase();
  if (low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80:')) return true;
  return false;
}

function normalizeAsn(input) {
  const m = String(input || '').trim().toUpperCase().match(/^(?:AS)?(\d{1,10})$/);
  if (!m) return null;
  const num = parseInt(m[1], 10);
  if (!num || num <= 0 || num > 4294967295) return null;
  return { num, label: `AS${num}` };
}

function isValidCidr(cidr) {
  if (!cidr || typeof cidr !== 'string') return false;
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  const family = net.isIP(parts[0]);
  if (family === 0) return false;
  const prefix = parseInt(parts[1], 10);
  if (!Number.isInteger(prefix)) return false;
  if (family === 4 && (prefix < 0 || prefix > 32)) return false;
  if (family === 6 && (prefix < 0 || prefix > 128)) return false;
  return true;
}

function fetchJsonHttps(url, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https://') ? https : http;
    const req = mod.get(url, { timeout: timeoutMs, headers: { 'User-Agent': 'ProxyTransferShield/1.0' } }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => {
        try {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(JSON.parse(buf));
          } else {
            reject(new Error(`HTTP ${res.statusCode}`));
          }
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Request timed out'));
    });
  });
}

async function lookupAsnDetails(asnLabel, asnNum) {
  let orgName = 'Unknown Organization';
  const ipv4Prefixes = [];
  const ipv6Prefixes = [];

  // 1. RIPEstat official free API for org name (holder) & announced prefixes
  try {
    const overview = await fetchJsonHttps(`https://stat.ripe.net/data/as-overview/data.json?resource=${encodeURIComponent(asnLabel)}`, 8000);
    if (overview?.data?.holder) {
      orgName = String(overview.data.holder).trim();
    }
  } catch {
    // Fallback to bgpview
    try {
      const bv = await fetchJsonHttps(`https://api.bgpview.io/asn/${asnNum}`, 8000);
      if (bv?.data?.name || bv?.data?.description_short) {
        orgName = [bv.data.name, bv.data.description_short].filter(Boolean).join(' - ');
      }
    } catch {
      // ignore
    }
  }

  try {
    const pfxData = await fetchJsonHttps(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=${encodeURIComponent(asnLabel)}`, 12000);
    const list = pfxData?.data?.prefixes || [];
    const seen = new Set();
    for (const item of list) {
      const cidr = String(item?.prefix || '').trim();
      if (!isValidCidr(cidr) || seen.has(cidr)) continue;
      seen.add(cidr);
      if (cidr.includes(':')) ipv6Prefixes.push(cidr);
      else ipv4Prefixes.push(cidr);
    }
  } catch {
    // Fallback to bgpview prefixes
    try {
      const bvPfx = await fetchJsonHttps(`https://api.bgpview.io/asn/${asnNum}/prefixes`, 12000);
      for (const item of bvPfx?.data?.ipv4_prefixes || []) {
        const cidr = String(item?.prefix || '').trim();
        if (isValidCidr(cidr) && !ipv4Prefixes.includes(cidr)) ipv4Prefixes.push(cidr);
      }
      for (const item of bvPfx?.data?.ipv6_prefixes || []) {
        const cidr = String(item?.prefix || '').trim();
        if (isValidCidr(cidr) && !ipv6Prefixes.includes(cidr)) ipv6Prefixes.push(cidr);
      }
    } catch {
      // ignore
    }
  }

  return { orgName, ipv4Prefixes, ipv6Prefixes };
}

const PRIVATE_V4_CIDRS = '{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }';
const PRIVATE_V6_CIDRS = '{ ::1/128, fc00::/7, fe80::/10 }';

function lookupGeoHttp(ip) {
  return new Promise((resolve) => {
    const url = `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,isp,org,as`;
    const req = http.get(url, { timeout: 3000 }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => {
        try {
          const j = JSON.parse(buf);
          if (j && j.status === 'success') {
            resolve({
              country: j.country || 'Unknown',
              countryCode: j.countryCode || '',
              region: j.regionName || '',
              city: j.city || '',
              isp: j.isp || j.org || '',
              as: j.as || '',
              fetchedAt: Date.now(),
            });
            return;
          }
        } catch {
          // ignore
        }
        resolve({ country: 'Unknown', countryCode: '', city: '', isp: '', as: '', fetchedAt: Date.now() });
      });
    });
    req.on('error', () => resolve({ country: 'Unknown', countryCode: '', city: '', isp: '', as: '', fetchedAt: Date.now() }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ country: 'Unknown', countryCode: '', city: '', isp: '', as: '', fetchedAt: Date.now() });
    });
  });
}

// Read total RX packets/bytes across non-loopback network interfaces on Linux
function readLinuxProcNetDev() {
  if (process.platform !== 'linux') return null;
  try {
    const raw = fs.readFileSync('/proc/net/dev', 'utf8');
    let rxPackets = 0;
    let rxBytes = 0;
    for (const line of raw.split('\n').slice(2)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf(':');
      if (idx === -1) continue;
      const iface = trimmed.slice(0, idx).trim();
      if (iface === 'lo' || iface.startsWith('veth') || iface.startsWith('docker') || iface.startsWith('br-')) continue;
      const cols = trimmed.slice(idx + 1).trim().split(/\s+/);
      rxBytes += parseInt(cols[0] || '0', 10) || 0;
      rxPackets += parseInt(cols[1] || '0', 10) || 0;
    }
    return { rxPackets, rxBytes };
  } catch {
    return null;
  }
}

class AttackProtectionEngine {
  constructor() {
    this.driver = 'mock';
    this.table = TABLE_NAME;
    this.state = safeReadJson(STATE_FILE, {
      rules: [],
      blockedIps: [], // { id, ip, attackType, reason, ruleName, portLabel, packets, blockedAt, expiresAt, active, geo }
      whitelistIps: [], // { id, ip, note, addedAt }
      whitelistAsns: [], // { id, asn, num, orgName, ipv4Prefixes, ipv6Prefixes, ipv4Count, ipv6Count, addedAt }
    });
    if (!Array.isArray(this.state.whitelistIps)) this.state.whitelistIps = [];
    if (!Array.isArray(this.state.whitelistAsns)) this.state.whitelistAsns = [];
    this.geoCache = safeReadJson(GEO_FILE, {});
    this.metrics = safeReadJson(METRICS_FILE, {
      minute: [], // last 24h (up to 1440 points): { ts, livePps, dropPps, rxMbps, peakDropPps, blockedCount }
      hour: [],   // last 30d (up to 720 points):  { ts, livePps, dropPps, rxMbps, peakDropPps, blockedCount }
    });

    this.events = []; // recent attack log events (in-memory, max 300)
    this.geoInFlight = new Set();

    // Live sampling counters
    this.prevNet = null;
    this.prevNetTs = 0;
    this.prevDrops = {}; // counterName -> packets
    this.prevPollTs = 0;
    this.seenBanIps = new Set();

    this.live = {
      livePps: 0,
      droppedPps: 0,
      rxMbps: 0,
      peakDropPps: 0,
      totalDroppedPackets: 0,
      dropsByType: {
        SYN_FLOOD: 0,
        UDP_FLOOD: 0,
        CONN_FLOOD: 0,
        RATE_LIMIT: 0,
        INVALID_PKT: 0,
        BAN_DROP: 0,
      },
      underAttack: false,
      lastSampleAt: Date.now(),
    };

    // Minute/hour rollup accumulators
    this.curMinute = null;
    this.curHour = null;
    this.persistTicks = 0;
    this.onUpdate = null;
    this.onEvent = null;
    this.pollTimer = null;
  }

  async init(callbacks = {}) {
    this.onUpdate = callbacks.onUpdate || null;
    this.onEvent = callbacks.onEvent || null;

    if (process.platform === 'linux' && config.firewallDriver !== 'mock') {
      try {
        await runCmd('nft', ['--version']);
        this.driver = 'nftables';
        await this.ensureTableAndSets();
        await this.syncAllRules();
      } catch (err) {
        console.warn('[AttackShield] nftables unavailable, using mock driver:', err.message);
        this.driver = 'mock';
      }
    } else {
      this.driver = 'mock';
    }

    // Recompute historical peak drop
    this.recomputeAllTimePeak();
    // Pre-seed seenBanIps from state
    for (const b of this.state.blockedIps) {
      if (b.active && b.ip) this.seenBanIps.add(b.ip);
    }

    // Start 2-second real-time poll loop
    this.pollTimer = setInterval(() => {
      this.poll().catch(() => {});
    }, 2000);

    return this.driver;
  }

  stop() {
    if (this.pollTimer) clearInterval(this.pollTimer);
  }

  recomputeAllTimePeak() {
    let peak = 0;
    for (const m of this.metrics.minute || []) peak = Math.max(peak, m.peakDropPps || m.dropPps || 0);
    for (const h of this.metrics.hour || []) peak = Math.max(peak, h.peakDropPps || h.dropPps || 0);
    this.live.peakDropPps = peak;
  }

  addEvent(level, type, message) {
    const entry = { ts: Date.now(), level, type, message };
    this.events.push(entry);
    if (this.events.length > 300) this.events.splice(0, this.events.length - 300);
    if (this.onEvent) this.onEvent(entry);
    return entry;
  }

  // =======================================================================
  // nftables Kernel Layer (STRICTLY scoped ONLY to user-added ports/ranges)
  // =======================================================================
  async ensureTableAndSets() {
    if (this.driver !== 'nftables') return;
    try {
      await runCmd('nft', ['list', 'table', 'inet', this.table]);
    } catch {
      await runCmd('nft', ['add', 'table', 'inet', this.table]);
    }

    // Named sets for trusted whitelist (bypass), ASN CIDR bypass, auto-banned & manually blocked IPs
    const setDefs = [
      ['atk_wl4', ['{', 'type', 'ipv4_addr', ';', '}']],
      ['atk_wl6', ['{', 'type', 'ipv6_addr', ';', '}']],
      ['atk_asn4', ['{', 'type', 'ipv4_addr', ';', 'flags', 'interval', ';', 'auto-merge', ';', '}']],
      ['atk_asn6', ['{', 'type', 'ipv6_addr', ';', 'flags', 'interval', ';', 'auto-merge', ';', '}']],
      ['atk_ban4', ['{', 'type', 'ipv4_addr', ';', 'flags', 'timeout', ';', '}']],
      ['atk_ban6', ['{', 'type', 'ipv6_addr', ';', 'flags', 'timeout', ';', '}']],
      ['atk_perm4', ['{', 'type', 'ipv4_addr', ';', '}']],
      ['atk_perm6', ['{', 'type', 'ipv6_addr', ';', '}']],
    ];
    for (const [name, tokens] of setDefs) {
      try {
        await runCmd('nft', ['list', 'set', 'inet', this.table, name]);
      } catch {
        await runCmd('nft', ['add', 'set', 'inet', this.table, name, ...tokens]);
      }
    }

    // Named counters so we can read exact per-attack-type packet drops
    for (const c of ['syn_drop', 'udp_drop', 'conn_drop', 'rate_drop', 'invalid_drop', 'ban_drop', 'pass_pkts']) {
      try {
        await runCmd('nft', ['list', 'counter', 'inet', this.table, c]);
      } catch {
        await runCmd('nft', ['add', 'counter', 'inet', this.table, c]);
      }
    }

    // Hook both INPUT (bare-metal) and FORWARD (Docker / Pterodactyl) with policy accept
    for (const [chain, hook] of [['input', 'input'], ['forward', 'forward']]) {
      try {
        await runCmd('nft', ['list', 'chain', 'inet', this.table, chain]);
      } catch {
        await runCmd('nft', [
          'add', 'chain', 'inet', this.table, chain,
          '{', 'type', 'filter', 'hook', hook, 'priority', '-20', ';', 'policy', 'accept', ';', '}',
        ]);
      }
    }
  }

  async syncAllRules() {
    if (this.driver !== 'nftables') return;
    await this.ensureTableAndSets();

    // Flush ONLY our dedicated attack table's hook chains (never touches other tables/ports!)
    await runCmd('nft', ['flush', 'chain', 'inet', this.table, 'input']);
    await runCmd('nft', ['flush', 'chain', 'inet', this.table, 'forward']);

    // Delete old per-rule chains
    try {
      const tableOut = await runCmd('nft', ['list', 'table', 'inet', this.table]);
      for (const line of tableOut.split('\n')) {
        const m = line.match(/chain\s+(atk_r_[a-zA-Z0-9_]+)/);
        if (m) {
          try {
            await runCmd('nft', ['flush', 'chain', 'inet', this.table, m[1]]);
            await runCmd('nft', ['delete', 'chain', 'inet', this.table, m[1]]);
          } catch {
            // ignore
          }
        }
      }
    } catch {
      // ignore
    }

    // Rebuild rules strictly for enabled user-configured ports / ranges
    for (const rule of this.state.rules) {
      if (!rule.enabled) continue;
      const ranges = parsePortSpec(rule.ports);
      if (ranges.length === 0) continue;

      const chainName = `atk_r_${sanitizeId(rule.id)}`;
      await runCmd('nft', ['add', 'chain', 'inet', this.table, chainName]);

      const synLimit = Math.max(1, parseInt(rule.synLimit, 10) || 25);
      const udpLimit = Math.max(1, parseInt(rule.udpLimit, 10) || 120);
      const ppsLimit = Math.max(1, parseInt(rule.ppsLimit, 10) || 200);
      const burst = Math.max(1, parseInt(rule.burst, 10) || 40);
      const connLimit = Math.max(1, parseInt(rule.connLimit, 10) || 12);
      // Clamp ban timeout to 46 days (nftables uint32 ms max is ~49.7 days)
      const banSec = Math.min(4000000, Math.max(10, parseInt(rule.banSeconds, 10) || 300));
      const banTo = `${banSec}s`;

      const doTcp = rule.proto === 'tcp' || rule.proto === 'both';
      const doUdp = rule.proto === 'udp' || rule.proto === 'both';

      for (const r of ranges) {
        const pSpec = r.nft; // e.g. "25565" or "19132-19140"

        if (doTcp) {
          // 0. PRIVATE / LOCAL / DOCKER IPs (127.x, 10.x, 172.16-31.x, 192.168.x, 169.254.x) — NEVER blocked!
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip', 'saddr', PRIVATE_V4_CIDRS, 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip6', 'saddr', PRIVATE_V6_CIDRS, 'counter', 'name', 'pass_pkts', 'accept']);

          // 0b. TRUSTED IP & ASN WHITELIST BYPASS (always accepted, never rate-limited or auto-banned!)
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip', 'saddr', '@atk_wl4', 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip6', 'saddr', '@atk_wl6', 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip', 'saddr', '@atk_asn4', 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip6', 'saddr', '@atk_asn6', 'counter', 'name', 'pass_pkts', 'accept']);

          // 1. Permanently / auto-banned IPs dropped ONLY on this port/range
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip', 'saddr', '@atk_perm4', 'counter', 'name', 'ban_drop', 'drop']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip6', 'saddr', '@atk_perm6', 'counter', 'name', 'ban_drop', 'drop']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip', 'saddr', '@atk_ban4', 'counter', 'name', 'ban_drop', 'drop']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ip6', 'saddr', '@atk_ban6', 'counter', 'name', 'ban_drop', 'drop']);

          // 2. Invalid / malformed TCP packets
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'ct', 'state', 'invalid', 'counter', 'name', 'invalid_drop', 'drop']);

          // 3. Per-IP concurrent connection limit (TCP exhaustion / slowloris) — real attack, auto-ban
          await runCmd('nft', [
            'add', 'rule', 'inet', this.table, chainName,
            'tcp', 'dport', pSpec, 'ct', 'state', 'new',
            'meter', `cm4_${sanitizeId(rule.id)}_${r.start}`, '{', 'ip', 'saddr', 'ct', 'count', 'over', String(connLimit), '}',
            'add', '@atk_ban4', '{', 'ip', 'saddr', 'timeout', banTo, '}',
            'counter', 'name', 'conn_drop', 'drop',
          ]).catch(async () => {
            await runCmd('nft', [
              'add', 'rule', 'inet', this.table, chainName,
              'tcp', 'dport', pSpec, 'ct', 'state', 'new',
              'ct', 'count', 'over', String(connLimit),
              'add', '@atk_ban4', '{', 'ip', 'saddr', 'timeout', banTo, '}',
              'counter', 'name', 'conn_drop', 'drop',
            ]).catch(() => {});
          });

          // 4. Per-IP TCP SYN flood protection (new connections only) — real attack, auto-ban
          await runCmd('nft', [
            'add', 'rule', 'inet', this.table, chainName,
            'tcp', 'dport', pSpec, 'tcp', 'flags', '&', '(fin|syn|rst|ack)', '==', 'syn',
            'meter', `sm4_${sanitizeId(rule.id)}_${r.start}`, '{', 'ip', 'saddr', 'limit', 'rate', 'over', `${synLimit}/second`, 'burst', String(burst), 'packets', '}',
            'add', '@atk_ban4', '{', 'ip', 'saddr', 'timeout', banTo, '}',
            'counter', 'name', 'syn_drop', 'drop',
          ]).catch(async () => {
            await runCmd('nft', [
              'add', 'rule', 'inet', this.table, chainName,
              'tcp', 'dport', pSpec, 'tcp', 'flags', 'syn',
              'limit', 'rate', 'over', `${synLimit}/second`, 'burst', String(burst), 'packets',
              'counter', 'name', 'syn_drop', 'drop',
            ]).catch(() => {});
          });

          // 5a. HARD TCP Flood auto-ban at 3x ppsLimit (prevents false-banning Jio/Airtel/Vi 4G/5G ACK bursts!)
          const hardPps = ppsLimit * 3;
          const hardBurst = Math.max(250, burst * 4);
          await runCmd('nft', [
            'add', 'rule', 'inet', this.table, chainName,
            'tcp', 'dport', pSpec,
            'meter', `rmb4_${sanitizeId(rule.id)}_${r.start}`, '{', 'ip', 'saddr', 'limit', 'rate', 'over', `${hardPps}/second`, 'burst', String(hardBurst), 'packets', '}',
            'add', '@atk_ban4', '{', 'ip', 'saddr', 'timeout', banTo, '}',
            'counter', 'name', 'rate_drop', 'drop',
          ]).catch(() => {});

          // 5b. Soft TCP rate-shape at ppsLimit: drop excess packets WITHOUT banning legit mobile micro-bursts
          await runCmd('nft', [
            'add', 'rule', 'inet', this.table, chainName,
            'tcp', 'dport', pSpec,
            'meter', `rm4_${sanitizeId(rule.id)}_${r.start}`, '{', 'ip', 'saddr', 'limit', 'rate', 'over', `${ppsLimit}/second`, 'burst', String(burst * 2), 'packets', '}',
            'counter', 'name', 'rate_drop', 'drop',
          ]).catch(() => {});

          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', pSpec, 'counter', 'name', 'pass_pkts', 'accept']);
        }

        if (doUdp) {
          // 0. PRIVATE / LOCAL / DOCKER IPs — NEVER blocked!
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip', 'saddr', PRIVATE_V4_CIDRS, 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip6', 'saddr', PRIVATE_V6_CIDRS, 'counter', 'name', 'pass_pkts', 'accept']);

          // 0b. TRUSTED IP & ASN WHITELIST BYPASS (always accepted, never rate-limited or auto-banned!)
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip', 'saddr', '@atk_wl4', 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip6', 'saddr', '@atk_wl6', 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip', 'saddr', '@atk_asn4', 'counter', 'name', 'pass_pkts', 'accept']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip6', 'saddr', '@atk_asn6', 'counter', 'name', 'pass_pkts', 'accept']);

          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip', 'saddr', '@atk_perm4', 'counter', 'name', 'ban_drop', 'drop']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip6', 'saddr', '@atk_perm6', 'counter', 'name', 'ban_drop', 'drop']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip', 'saddr', '@atk_ban4', 'counter', 'name', 'ban_drop', 'drop']);
          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'ip6', 'saddr', '@atk_ban6', 'counter', 'name', 'ban_drop', 'drop']);

          // Per-IP UDP flood protection: hard auto-ban at 2x udpLimit, soft drop excess at udpLimit
          const hardUdp = udpLimit * 2;
          const hardUdpBurst = Math.max(250, burst * 4);
          await runCmd('nft', [
            'add', 'rule', 'inet', this.table, chainName,
            'udp', 'dport', pSpec,
            'meter', `umb4_${sanitizeId(rule.id)}_${r.start}`, '{', 'ip', 'saddr', 'limit', 'rate', 'over', `${hardUdp}/second`, 'burst', String(hardUdpBurst), 'packets', '}',
            'add', '@atk_ban4', '{', 'ip', 'saddr', 'timeout', banTo, '}',
            'counter', 'name', 'udp_drop', 'drop',
          ]).catch(() => {});

          await runCmd('nft', [
            'add', 'rule', 'inet', this.table, chainName,
            'udp', 'dport', pSpec,
            'meter', `um4_${sanitizeId(rule.id)}_${r.start}`, '{', 'ip', 'saddr', 'limit', 'rate', 'over', `${udpLimit}/second`, 'burst', String(burst * 2), 'packets', '}',
            'counter', 'name', 'udp_drop', 'drop',
          ]).catch(async () => {
            await runCmd('nft', [
              'add', 'rule', 'inet', this.table, chainName,
              'udp', 'dport', pSpec,
              'limit', 'rate', 'over', `${udpLimit}/second`, 'burst', String(burst * 2), 'packets',
              'counter', 'name', 'udp_drop', 'drop',
            ]).catch(() => {});
          });

          await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', pSpec, 'counter', 'name', 'pass_pkts', 'accept']);
        }
      }

      // Attach jump rules ONLY on the configured port/range (other ports never even enter chainName!)
      for (const hookChain of ['input', 'forward']) {
        for (const r of ranges) {
          if (doTcp) {
            await runCmd('nft', ['add', 'rule', 'inet', this.table, hookChain, 'tcp', 'dport', r.nft, 'jump', chainName]);
          }
          if (doUdp) {
            await runCmd('nft', ['add', 'rule', 'inet', this.table, hookChain, 'udp', 'dport', r.nft, 'jump', chainName]);
          }
        }
      }
    }

    // Re-apply trusted whitelist IPs in kernel bypass set
    for (const w of this.state.whitelistIps) {
      if (w.ip) await this.kernelWhitelistAdd(w.ip).catch(() => {});
    }

    // Re-apply trusted ASN CIDR prefixes in kernel bypass sets
    await this.kernelRebuildAsnSets().catch(() => {});

    // Re-apply permanent manual blocks in kernel set
    for (const b of this.state.blockedIps) {
      if (b.active && b.permanent && b.ip && !this.isWhitelistedIp(b.ip) && !isPrivateIp(b.ip)) {
        await this.kernelBanIp(b.ip, 0).catch(() => {});
      }
    }
  }

  async kernelRebuildAsnSets() {
    if (this.driver !== 'nftables') return;
    await runCmd('nft', ['flush', 'set', 'inet', this.table, 'atk_asn4']).catch(() => {});
    await runCmd('nft', ['flush', 'set', 'inet', this.table, 'atk_asn6']).catch(() => {});

    const allV4 = new Set();
    const allV6 = new Set();
    for (const a of this.state.whitelistAsns) {
      for (const p of a.ipv4Prefixes || []) if (isValidCidr(p)) allV4.add(p);
      for (const p of a.ipv6Prefixes || []) if (isValidCidr(p)) allV6.add(p);
    }

    const v4Arr = Array.from(allV4);
    const v6Arr = Array.from(allV6);
    for (let i = 0; i < v4Arr.length; i += 100) {
      const chunk = v4Arr.slice(i, i + 100);
      await runCmd('nft', ['add', 'element', 'inet', this.table, 'atk_asn4', `{ ${chunk.join(', ')} }`]).catch(() => {});
    }
    for (let i = 0; i < v6Arr.length; i += 100) {
      const chunk = v6Arr.slice(i, i + 100);
      await runCmd('nft', ['add', 'element', 'inet', this.table, 'atk_asn6', `{ ${chunk.join(', ')} }`]).catch(() => {});
    }
  }

  isWhitelistedIp(ip) {
    return this.state.whitelistIps.some((w) => w.ip === ip);
  }

  async kernelWhitelistAdd(rawIp) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) throw new Error('Invalid IP');
    if (this.driver !== 'nftables') return;
    const { ip, family } = parsed;
    const setName = family === 6 ? 'atk_wl6' : 'atk_wl4';
    await runCmd('nft', ['add', 'element', 'inet', this.table, setName, `{ ${ip} }`]);
    await this.kernelUnbanIp(ip);
  }

  async kernelWhitelistRemove(rawIp) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) return;
    if (this.driver !== 'nftables') return;
    const { ip, family } = parsed;
    const setName = family === 6 ? 'atk_wl6' : 'atk_wl4';
    try {
      await runCmd('nft', ['delete', 'element', 'inet', this.table, setName, `{ ${ip} }`]);
    } catch {
      // ignore if absent
    }
  }

  async kernelBanIp(rawIp, durationSeconds = 0) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) throw new Error('Invalid IP');
    if (this.driver !== 'nftables') return;
    const { ip, family } = parsed;
    if (durationSeconds > 0) {
      const setName = family === 6 ? 'atk_ban6' : 'atk_ban4';
      await runCmd('nft', ['add', 'element', 'inet', this.table, setName, `{ ${ip} timeout ${durationSeconds}s }`]);
    } else {
      const setName = family === 6 ? 'atk_perm6' : 'atk_perm4';
      await runCmd('nft', ['add', 'element', 'inet', this.table, setName, `{ ${ip} }`]);
    }
  }

  async kernelUnbanIp(rawIp) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) return;
    if (this.driver !== 'nftables') return;
    const { ip, family } = parsed;
    const sets = family === 6 ? ['atk_ban6', 'atk_perm6'] : ['atk_ban4', 'atk_perm4'];
    for (const setName of sets) {
      try {
        await runCmd('nft', ['delete', 'element', 'inet', this.table, setName, `{ ${ip} }`]);
      } catch {
        // ignore if absent
      }
    }
  }

  // =======================================================================
  // Real-time Polling: /proc/net/dev + nftables counters + banned IP sets
  // =======================================================================
  async poll() {
    const now = Date.now();
    const dt = this.prevPollTs ? Math.max(0.5, (now - this.prevPollTs) / 1000) : 2;
    this.prevPollTs = now;

    // 1. Live machine RX packets/s & Mbps from /proc/net/dev
    const net = readLinuxProcNetDev();
    let livePps = 0;
    let rxMbps = 0;
    if (net) {
      if (this.prevNet && this.prevNetTs) {
        const ndt = Math.max(0.5, (now - this.prevNetTs) / 1000);
        livePps = Math.max(0, Math.round((net.rxPackets - this.prevNet.rxPackets) / ndt));
        rxMbps = Math.max(0, Number((((net.rxBytes - this.prevNet.rxBytes) * 8) / ndt / 1_000_000).toFixed(2)));
      }
      this.prevNet = net;
      this.prevNetTs = now;
    }

    // 2. Kernel drop counters from nftables
    let droppedPps = 0;
    let totalDropped = 0;
    const typeDelta = { SYN_FLOOD: 0, UDP_FLOOD: 0, CONN_FLOOD: 0, RATE_LIMIT: 0, INVALID_PKT: 0, BAN_DROP: 0 };

    if (this.driver === 'nftables') {
      try {
        const out = await runCmd('nft', ['list', 'counters', 'table', 'inet', this.table]);
        const nameMap = {
          syn_drop: 'SYN_FLOOD',
          udp_drop: 'UDP_FLOOD',
          conn_drop: 'CONN_FLOOD',
          rate_drop: 'RATE_LIMIT',
          invalid_drop: 'INVALID_PKT',
          ban_drop: 'BAN_DROP',
        };
        const rx = /counter\s+([a-z_]+)\s*\{[^}]*packets\s+(\d+)/g;
        let m;
        while ((m = rx.exec(out)) !== null) {
          const cName = m[1];
          const pkts = parseInt(m[2], 10) || 0;
          if (nameMap[cName]) {
            const typeKey = nameMap[cName];
            this.live.dropsByType[typeKey] = pkts;
            totalDropped += pkts;
            if (typeof this.prevDrops[cName] === 'number' && pkts >= this.prevDrops[cName]) {
              const delta = pkts - this.prevDrops[cName];
              typeDelta[typeKey] = delta;
              droppedPps += Math.round(delta / dt);
            }
            this.prevDrops[cName] = pkts;
          }
        }
      } catch {
        // ignore transient nft error
      }

      // 3. Detect newly auto-banned IPs from @atk_ban4 / @atk_ban6
      try {
        // ONLY consider counters that actually trigger @atk_ban4/@atk_ban6 additions
        // (never mislabel as INVALID_PKT or BAN_DROP!)
        const banTriggers = ['SYN_FLOOD', 'UDP_FLOOD', 'CONN_FLOOD', 'RATE_LIMIT']
          .filter((k) => (typeDelta[k] || 0) > 0)
          .sort((a, b) => (typeDelta[b] || 0) - (typeDelta[a] || 0));
        const dominantType = banTriggers[0] || 'RATE_LIMIT';
        const reasonMap = {
          SYN_FLOOD: 'Exceeded TCP SYN flood limit on protected port',
          UDP_FLOOD: 'Exceeded UDP flood limit on protected port',
          CONN_FLOOD: 'Exceeded max concurrent TCP connections per IP',
          RATE_LIMIT: 'Exceeded per-IP packet rate limit',
        };
        const enabledRules = this.state.rules.filter((r) => r.enabled);
        const firstRule = enabledRules[0] || null;
        const limitLabelMap = {
          SYN_FLOOD: firstRule ? `> ${firstRule.synLimit} syn/s` : 'SYN limit',
          UDP_FLOOD: firstRule ? `> ${firstRule.udpLimit * 2} udp/s (hard ban)` : 'UDP limit',
          CONN_FLOOD: firstRule ? `> ${firstRule.connLimit} conns` : 'Conn limit',
          RATE_LIMIT: firstRule ? `> ${firstRule.ppsLimit * 3} pps (hard ban)` : 'PPS limit',
        };
        const ruleBanMs = (firstRule ? Math.min(4000000, Math.max(10, parseInt(firstRule.banSeconds, 10) || 300)) : 300) * 1000;
        const activeRuleLabels = enabledRules.map((r) => r.ports).join(', ') || '-';
        const triggerPackets = typeDelta[dominantType] || 0;
        const ppsAtBlock = Math.round(triggerPackets / dt);
        const limitLabel = limitLabelMap[dominantType] || '';
        const currentKernelIps = new Set();

        for (const setName of ['atk_ban4', 'atk_ban6']) {
          const out = await runCmd('nft', ['list', 'set', 'inet', this.table, setName]).catch(() => '');
          // Match elements like: 1.2.3.4 timeout 5m expires 4m58s
          const elRx = /([0-9a-fA-F.:]+)\s+timeout\s+\S+(?:\s+expires\s+(\S+))?/g;
          let em;
          while ((em = elRx.exec(out)) !== null) {
            const rawIp = em[1];
            const norm = normalizeIp(rawIp);
            if (!norm) continue;
            currentKernelIps.add(norm.ip);
            if (!this.seenBanIps.has(norm.ip)) {
              this.seenBanIps.add(norm.ip);
              const existing = this.state.blockedIps.find((b) => b.ip === norm.ip && b.active);
              if (!existing) {
                const entry = {
                  id: `ab_${crypto.randomBytes(5).toString('hex')}`,
                  ip: norm.ip,
                  attackType: dominantType,
                  reason: reasonMap[dominantType] || 'Kernel rate limit triggered',
                  portLabel: activeRuleLabels,
                  packets: triggerPackets,
                  ppsAtBlock,
                  limitLabel,
                  blockedAt: now,
                  expiresAt: now + ruleBanMs,
                  permanent: false,
                  active: true,
                  geo: this.getCachedGeo(norm.ip),
                };
                this.state.blockedIps.unshift(entry);
                if (this.state.blockedIps.length > 500) this.state.blockedIps.length = 500;
                this.addEvent(
                  'ERROR',
                  dominantType,
                  `KERNEL BLOCK ${norm.ip} (${entry.geo.country || 'Resolving...'}) — ${entry.reason} | ${triggerPackets} pkts (~${ppsAtBlock} pps, limit ${limitLabel}) [ports: ${activeRuleLabels}]`
                );
                this.resolveGeoAsync(entry.ip);
              }
            }
          }
        }

        // Mark expired non-permanent bans inactive
        for (const b of this.state.blockedIps) {
          if (b.active && !b.permanent && !currentKernelIps.has(b.ip) && now - b.blockedAt > 5000) {
            b.active = false;
            this.seenBanIps.delete(b.ip);
          }
        }
      } catch {
        // ignore
      }
    }

    // Update live state
    this.live.livePps = livePps;
    this.live.droppedPps = droppedPps;
    this.live.rxMbps = rxMbps;
    this.live.totalDroppedPackets = totalDropped;
    if (droppedPps > this.live.peakDropPps) this.live.peakDropPps = droppedPps;
    this.live.underAttack = droppedPps >= 10;
    this.live.lastSampleAt = now;

    // Roll up into minute & hour buckets for 12h / 1d / 7d / 14d / 30d graphs
    this.recordSample(now, livePps, droppedPps, rxMbps);

    this.persistTicks++;
    if (this.persistTicks >= 30) { // persist every ~60s
      this.persistTicks = 0;
      this.saveAll();
    }

    if (this.onUpdate) {
      this.onUpdate(this.getLiveSummary());
    }
  }

  recordSample(now, livePps, dropPps, rxMbps) {
    const activeBlocked = this.state.blockedIps.filter((b) => b.active).length;
    const minBucket = Math.floor(now / 60000) * 60000;
    const hourBucket = Math.floor(now / 3600000) * 3600000;

    // Minute rollup (keep 24h = 1440 points)
    if (!this.curMinute || this.curMinute.ts !== minBucket) {
      if (this.curMinute) {
        this.metrics.minute.push({
          ts: this.curMinute.ts,
          livePps: Math.round(this.curMinute.liveSum / this.curMinute.count),
          dropPps: Math.round(this.curMinute.dropSum / this.curMinute.count),
          rxMbps: Number((this.curMinute.mbpsSum / this.curMinute.count).toFixed(2)),
          peakDropPps: this.curMinute.peakDropPps,
          blockedCount: this.curMinute.blockedCount,
        });
        if (this.metrics.minute.length > 1440) {
          this.metrics.minute.splice(0, this.metrics.minute.length - 1440);
        }
      }
      this.curMinute = { ts: minBucket, liveSum: 0, dropSum: 0, mbpsSum: 0, count: 0, peakDropPps: 0, blockedCount: activeBlocked };
    }
    this.curMinute.liveSum += livePps;
    this.curMinute.dropSum += dropPps;
    this.curMinute.mbpsSum += rxMbps;
    this.curMinute.count++;
    this.curMinute.peakDropPps = Math.max(this.curMinute.peakDropPps, dropPps);
    this.curMinute.blockedCount = Math.max(this.curMinute.blockedCount, activeBlocked);

    // Hour rollup (keep 30d = 720 points)
    if (!this.curHour || this.curHour.ts !== hourBucket) {
      if (this.curHour) {
        this.metrics.hour.push({
          ts: this.curHour.ts,
          livePps: Math.round(this.curHour.liveSum / this.curHour.count),
          dropPps: Math.round(this.curHour.dropSum / this.curHour.count),
          rxMbps: Number((this.curHour.mbpsSum / this.curHour.count).toFixed(2)),
          peakDropPps: this.curHour.peakDropPps,
          blockedCount: this.curHour.blockedCount,
        });
        if (this.metrics.hour.length > 720) {
          this.metrics.hour.splice(0, this.metrics.hour.length - 720);
        }
      }
      this.curHour = { ts: hourBucket, liveSum: 0, dropSum: 0, mbpsSum: 0, count: 0, peakDropPps: 0, blockedCount: activeBlocked };
    }
    this.curHour.liveSum += livePps;
    this.curHour.dropSum += dropPps;
    this.curHour.mbpsSum += rxMbps;
    this.curHour.count++;
    this.curHour.peakDropPps = Math.max(this.curHour.peakDropPps, dropPps);
    this.curHour.blockedCount = Math.max(this.curHour.blockedCount, activeBlocked);
  }

  getCachedGeo(ip) {
    if (isPrivateIp(ip)) return { country: 'Private/LAN', countryCode: 'LAN', city: '', isp: 'Local Network', as: '' };
    return this.geoCache[ip] || { country: 'Resolving...', countryCode: '', city: '', isp: '', as: '' };
  }

  resolveGeoAsync(ip) {
    if (!ip || isPrivateIp(ip) || this.geoInFlight.has(ip)) return;
    if (this.geoCache[ip] && this.geoCache[ip].country && this.geoCache[ip].country !== 'Unknown') {
      this.applyGeoToEntries(ip, this.geoCache[ip]);
      return;
    }
    this.geoInFlight.add(ip);
    lookupGeoHttp(ip).then((geo) => {
      this.geoCache[ip] = geo;
      safeWriteJson(GEO_FILE, this.geoCache);
      this.applyGeoToEntries(ip, geo);
      this.geoInFlight.delete(ip);
      safeWriteJson(STATE_FILE, this.state);
      if (this.onUpdate) this.onUpdate(this.getLiveSummary());
    });
  }

  applyGeoToEntries(ip, geo) {
    for (const b of this.state.blockedIps) {
      if (b.ip === ip) b.geo = geo;
    }
  }

  saveAll() {
    safeWriteJson(STATE_FILE, this.state);
    safeWriteJson(METRICS_FILE, this.metrics);
  }

  // =======================================================================
  // Public API Helpers
  // =======================================================================
  getLiveSummary() {
    const activeBlocked = this.state.blockedIps.filter((b) => b.active).length;
    return {
      driver: this.driver,
      live: {
        ...this.live,
        activeBlockedIps: activeBlocked,
        totalBlockedHistory: this.state.blockedIps.length,
        protectedRuleCount: this.state.rules.filter((r) => r.enabled).length,
      },
    };
  }

  getMetricsForRange(range = '12h') {
    const now = Date.now();
    const rangeMap = {
      '12h': { ms: 12 * 3600 * 1000, bucket: 'minute' },
      '1d':  { ms: 24 * 3600 * 1000, bucket: 'minute' },
      '7d':  { ms: 7 * 24 * 3600 * 1000, bucket: 'hour' },
      '14d': { ms: 14 * 24 * 3600 * 1000, bucket: 'hour' },
      '30d': { ms: 30 * 24 * 3600 * 1000, bucket: 'hour' },
    };
    const cfg = rangeMap[range] || rangeMap['12h'];
    const cutoff = now - cfg.ms;
    const base = (this.metrics[cfg.bucket] || []).filter((pt) => pt.ts >= cutoff);

    // Append current in-progress bucket so chart updates in real time
    const cur = cfg.bucket === 'minute' ? this.curMinute : this.curHour;
    const points = [...base];
    if (cur && cur.count > 0 && cur.ts >= cutoff) {
      points.push({
        ts: cur.ts,
        livePps: Math.round(cur.liveSum / cur.count),
        dropPps: Math.round(cur.dropSum / cur.count),
        rxMbps: Number((cur.mbpsSum / cur.count).toFixed(2)),
        peakDropPps: cur.peakDropPps,
        blockedCount: cur.blockedCount,
      });
    }

    let rangePeakDrop = 0;
    for (const pt of points) {
      rangePeakDrop = Math.max(rangePeakDrop, pt.peakDropPps || pt.dropPps || 0);
    }

    return {
      range: rangeMap[range] ? range : '12h',
      points,
      rangePeakDrop: Math.max(rangePeakDrop, this.live.droppedPps),
    };
  }

  getOverview(range = '12h') {
    return {
      ...this.getLiveSummary(),
      rules: this.state.rules,
      whitelistIps: this.state.whitelistIps,
      whitelistAsns: this.state.whitelistAsns.map((a) => ({
        id: a.id,
        asn: a.asn,
        num: a.num,
        orgName: a.orgName,
        ipv4Count: a.ipv4Count ?? (a.ipv4Prefixes || []).length,
        ipv6Count: a.ipv6Count ?? (a.ipv6Prefixes || []).length,
        addedAt: a.addedAt,
      })),
      blockedIps: this.state.blockedIps.slice(0, 300),
      metrics: this.getMetricsForRange(range),
      events: this.events.slice(-150),
    };
  }

  // Trusted ASN Whitelist CRUD (whitelist entire ASN + show company name)
  async addWhitelistAsn({ asn }) {
    const parsed = normalizeAsn(asn);
    if (!parsed) throw new Error('Invalid ASN (use format like AS13335 or 13335)');

    const { orgName, ipv4Prefixes, ipv6Prefixes } = await lookupAsnDetails(parsed.label, parsed.num);
    if (ipv4Prefixes.length === 0 && ipv6Prefixes.length === 0 && orgName === 'Unknown Organization') {
      throw new Error(`Could not resolve ${parsed.label} — check ASN number or internet access`);
    }

    let entry = this.state.whitelistAsns.find((a) => a.asn === parsed.label);
    if (entry) {
      entry.orgName = orgName;
      entry.ipv4Prefixes = ipv4Prefixes;
      entry.ipv6Prefixes = ipv6Prefixes;
      entry.ipv4Count = ipv4Prefixes.length;
      entry.ipv6Count = ipv6Prefixes.length;
      entry.addedAt = Date.now();
    } else {
      entry = {
        id: `asn_${crypto.randomBytes(5).toString('hex')}`,
        asn: parsed.label,
        num: parsed.num,
        orgName,
        ipv4Prefixes,
        ipv6Prefixes,
        ipv4Count: ipv4Prefixes.length,
        ipv6Count: ipv6Prefixes.length,
        addedAt: Date.now(),
      };
      this.state.whitelistAsns.unshift(entry);
    }

    // Auto-unban any currently blocked IP whose cached geo matches this ASN
    for (const b of this.state.blockedIps) {
      if (b.active && b.geo?.as && String(b.geo.as).toUpperCase().startsWith(parsed.label + ' ')) {
        b.active = false;
        this.seenBanIps.delete(b.ip);
        await this.kernelUnbanIp(b.ip).catch(() => {});
      }
    }

    await this.kernelRebuildAsnSets();
    safeWriteJson(STATE_FILE, this.state);
    this.addEvent(
      'SUCCESS',
      'ASN_WHITELIST',
      `WHITELISTED ${entry.asn} (${entry.orgName}) — ${entry.ipv4Count} IPv4 + ${entry.ipv6Count} IPv6 prefixes [${this.driver}]`
    );
    return {
      id: entry.id,
      asn: entry.asn,
      num: entry.num,
      orgName: entry.orgName,
      ipv4Count: entry.ipv4Count,
      ipv6Count: entry.ipv6Count,
      addedAt: entry.addedAt,
    };
  }

  async removeWhitelistAsn(asnId) {
    const idx = this.state.whitelistAsns.findIndex((a) => a.id === asnId);
    if (idx === -1) return null;
    const [removed] = this.state.whitelistAsns.splice(idx, 1);
    await this.kernelRebuildAsnSets();
    safeWriteJson(STATE_FILE, this.state);
    this.addEvent('WARN', 'ASN_WHITELIST', `Removed ${removed.asn} (${removed.orgName}) from ASN whitelist`);
    return removed;
  }

  // Trusted Whitelist CRUD (bypass ALL rate limits / auto-bans)
  async addWhitelistIp({ ip, note }) {
    const norm = normalizeIp(ip);
    if (!norm) throw new Error('Invalid IP address');

    let entry = this.state.whitelistIps.find((w) => w.ip === norm.ip);
    if (entry) {
      if (note !== undefined) entry.note = String(note || '').trim();
    } else {
      entry = {
        id: `wl_${crypto.randomBytes(5).toString('hex')}`,
        ip: norm.ip,
        note: String(note || 'Trusted IP / Proxy').trim(),
        addedAt: Date.now(),
      };
      this.state.whitelistIps.unshift(entry);
    }

    // Automatically clear any active ban for this newly trusted IP
    this.seenBanIps.delete(norm.ip);
    for (const b of this.state.blockedIps) {
      if (b.ip === norm.ip && b.active) b.active = false;
    }

    await this.kernelWhitelistAdd(norm.ip);
    safeWriteJson(STATE_FILE, this.state);
    this.addEvent('SUCCESS', 'WHITELIST', `TRUSTED IP ADDED ${norm.ip} (${entry.note}) — bypassed all shield limits [${this.driver}]`);
    return entry;
  }

  async removeWhitelistIp(wlId) {
    const idx = this.state.whitelistIps.findIndex((w) => w.id === wlId);
    if (idx === -1) return null;
    const [removed] = this.state.whitelistIps.splice(idx, 1);
    await this.kernelWhitelistRemove(removed.ip);
    safeWriteJson(STATE_FILE, this.state);
    this.addEvent('WARN', 'WHITELIST', `Removed trusted IP ${removed.ip} from shield bypass`);
    return removed;
  }

  // Rules CRUD
  async addRule({ name, proto, ports, synLimit, udpLimit, ppsLimit, burst, connLimit, banSeconds, enabled }) {
    const parsedRanges = parsePortSpec(ports);
    if (parsedRanges.length === 0) {
      throw new Error('Provide a valid port or range (e.g. 25565 or 19132-19140)');
    }
    const rule = {
      id: `rl_${crypto.randomBytes(5).toString('hex')}`,
      name: String(name || `Rule ${parsedRanges[0].label}`).trim(),
      proto: ['tcp', 'udp', 'both'].includes(proto) ? proto : 'both',
      ports: parsedRanges.map((r) => r.label).join(', '),
      synLimit: Math.max(1, parseInt(synLimit, 10) || 25),
      udpLimit: Math.max(1, parseInt(udpLimit, 10) || 120),
      ppsLimit: Math.max(1, parseInt(ppsLimit, 10) || 200),
      burst: Math.max(1, parseInt(burst, 10) || 40),
      connLimit: Math.max(1, parseInt(connLimit, 10) || 12),
      banSeconds: Math.min(4000000, Math.max(10, parseInt(banSeconds, 10) || 300)),
      enabled: enabled !== false,
      createdAt: Date.now(),
    };
    this.state.rules.push(rule);
    safeWriteJson(STATE_FILE, this.state);
    await this.syncAllRules();
    this.addEvent('SUCCESS', 'RULE_ADD', `Protected port rule "${rule.name}" active (${rule.proto.toUpperCase()} ${rule.ports}) [${this.driver}]`);
    return rule;
  }

  async updateRule(ruleId, patch) {
    const rule = this.state.rules.find((r) => r.id === ruleId);
    if (!rule) return null;
    if (patch.ports !== undefined) {
      const parsedRanges = parsePortSpec(patch.ports);
      if (parsedRanges.length === 0) throw new Error('Invalid port or range');
      rule.ports = parsedRanges.map((r) => r.label).join(', ');
    }
    if (patch.name !== undefined) rule.name = String(patch.name).trim();
    if (patch.proto && ['tcp', 'udp', 'both'].includes(patch.proto)) rule.proto = patch.proto;
    if (patch.synLimit !== undefined) rule.synLimit = Math.max(1, parseInt(patch.synLimit, 10) || 25);
    if (patch.udpLimit !== undefined) rule.udpLimit = Math.max(1, parseInt(patch.udpLimit, 10) || 120);
    if (patch.ppsLimit !== undefined) rule.ppsLimit = Math.max(1, parseInt(patch.ppsLimit, 10) || 200);
    if (patch.burst !== undefined) rule.burst = Math.max(1, parseInt(patch.burst, 10) || 40);
    if (patch.connLimit !== undefined) rule.connLimit = Math.max(1, parseInt(patch.connLimit, 10) || 12);
    if (patch.banSeconds !== undefined) rule.banSeconds = Math.min(4000000, Math.max(10, parseInt(patch.banSeconds, 10) || 300));
    if (patch.enabled !== undefined) rule.enabled = Boolean(patch.enabled);

    safeWriteJson(STATE_FILE, this.state);
    await this.syncAllRules();
    this.addEvent('INFO', 'RULE_UPD', `Updated rule "${rule.name}" (${rule.proto.toUpperCase()} ${rule.ports}, enabled=${rule.enabled})`);
    return rule;
  }

  async deleteRule(ruleId) {
    const idx = this.state.rules.findIndex((r) => r.id === ruleId);
    if (idx === -1) return null;
    const [removed] = this.state.rules.splice(idx, 1);
    safeWriteJson(STATE_FILE, this.state);
    await this.syncAllRules();
    this.addEvent('WARN', 'RULE_DEL', `Removed rule "${removed.name}" (${removed.ports})`);
    return removed;
  }

  // Manual IP Block / Unblock
  async manualBlockIp({ ip, attackType, reason, durationSeconds }) {
    const norm = normalizeIp(ip);
    if (!norm) throw new Error('Invalid IP address');
    if (isPrivateIp(norm.ip)) {
      throw new Error(`IP ${norm.ip} is a private/local/Docker IP and is always protected from blocking`);
    }
    if (this.isWhitelistedIp(norm.ip)) {
      throw new Error(`IP ${norm.ip} is in Trusted Whitelist — remove it from whitelist first`);
    }
    const dur = Math.max(0, parseInt(durationSeconds, 10) || 0); // 0 = permanent
    const permanent = dur === 0;
    const aType = String(attackType || 'MANUAL_BLOCK').toUpperCase();
    const rsn = String(reason || 'Manually blocked by admin').trim();

    await this.kernelBanIp(norm.ip, dur);
    this.seenBanIps.add(norm.ip);

    let entry = this.state.blockedIps.find((b) => b.ip === norm.ip && b.active);
    if (entry) {
      entry.attackType = aType;
      entry.reason = rsn;
      entry.permanent = permanent;
      entry.expiresAt = permanent ? null : Date.now() + dur * 1000;
    } else {
      entry = {
        id: `ab_${crypto.randomBytes(5).toString('hex')}`,
        ip: norm.ip,
        attackType: aType,
        reason: rsn,
        portLabel: this.state.rules.filter((r) => r.enabled).map((r) => r.ports).join(', ') || '-',
        packets: 0,
        blockedAt: Date.now(),
        expiresAt: permanent ? null : Date.now() + dur * 1000,
        permanent,
        active: true,
        geo: this.getCachedGeo(norm.ip),
      };
      this.state.blockedIps.unshift(entry);
    }

    safeWriteJson(STATE_FILE, this.state);
    this.resolveGeoAsync(norm.ip);
    this.addEvent('ERROR', aType, `MANUAL BLOCK ${norm.ip} (${permanent ? 'PERM' : dur + 's'}) — ${rsn} [${this.driver}]`);
    return entry;
  }

  async unblockIp(blockId) {
    const entry = this.state.blockedIps.find((b) => b.id === blockId);
    if (!entry) return null;
    entry.active = false;
    this.seenBanIps.delete(entry.ip);
    await this.kernelUnbanIp(entry.ip);
    safeWriteJson(STATE_FILE, this.state);
    this.addEvent('SUCCESS', 'UNBLOCK', `Unblocked IP ${entry.ip} from attack firewall`);
    return entry;
  }

  async clearInactiveBlocks() {
    const before = this.state.blockedIps.length;
    this.state.blockedIps = this.state.blockedIps.filter((b) => b.active);
    safeWriteJson(STATE_FILE, this.state);
    return { removed: before - this.state.blockedIps.length };
  }
}

module.exports = { AttackProtectionEngine, parsePortSpec };
