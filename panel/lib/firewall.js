const { execFile } = require('child_process');
const net = require('net');
const config = require('./config');

function runCmd(cmd, args) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: 8000 }, (err, stdout, stderr) => {
      if (err) {
        const msg = (stderr || err.message || '').trim();
        return reject(new Error(`${cmd} ${args.join(' ')} failed: ${msg}`));
      }
      resolve(stdout.trim());
    });
  });
}

function sanitizeId(id) {
  return String(id || '').replace(/[^a-zA-Z0-9_]/g, '').slice(0, 20);
}

function normalizeIp(ip) {
  if (!ip || typeof ip !== 'string') return null;
  let cleaned = ip.trim();
  if (cleaned.startsWith('::ffff:')) cleaned = cleaned.slice(7);
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) cleaned = cleaned.slice(1, -1);
  const family = net.isIP(cleaned);
  if (family === 0) return null;
  return { ip: cleaned, family };
}

class FirewallManager {
  constructor() {
    this.driver = 'mock';
    this.table = config.nftTableName;
    // Track active kernel IPs per proxyId (ip -> { refCount, family, updatedAt })
    this.proxyIpRefs = new Map();
    this.initialized = false;
  }

  async init() {
    if (process.platform !== 'linux' || config.firewallDriver === 'mock') {
      this.driver = 'mock';
      this.initialized = true;
      return this.driver;
    }

    if (config.firewallDriver === 'nftables' || config.firewallDriver === 'auto') {
      try {
        await runCmd('nft', ['--version']);
        await this.ensureNftTable();
        this.driver = 'nftables';
        this.initialized = true;
        return this.driver;
      } catch (err) {
        if (config.firewallDriver === 'nftables') {
          console.error('[Firewall] nftables requested but unavailable, falling back to mock:', err.message);
          this.driver = 'mock';
          this.initialized = true;
          return this.driver;
        }
      }
    }

    if (config.firewallDriver === 'ipset' || config.firewallDriver === 'auto') {
      try {
        await runCmd('ipset', ['--version']);
        await runCmd('iptables', ['--version']);
        this.driver = 'ipset';
        this.initialized = true;
        return this.driver;
      } catch (err) {
        console.warn('[Firewall] ipset/iptables unavailable, using mock driver:', err.message);
      }
    }

    this.driver = 'mock';
    this.initialized = true;
    return this.driver;
  }

  getDriver() {
    return this.driver;
  }

  async ensureNftTable() {
    try {
      await runCmd('nft', ['list', 'table', 'inet', this.table]);
    } catch {
      await runCmd('nft', ['add', 'table', 'inet', this.table]);
    }
    // Hook INPUT (host-mode Velocity)
    try {
      await runCmd('nft', ['list', 'chain', 'inet', this.table, 'input']);
    } catch {
      await runCmd('nft', [
        'add', 'chain', 'inet', this.table, 'input',
        '{', 'type', 'filter', 'hook', 'input', 'priority', '-10', ';', 'policy', 'accept', ';', '}',
      ]);
    }
    // Hook FORWARD (Docker / Pterodactyl container Velocity — bypasses INPUT!)
    try {
      await runCmd('nft', ['list', 'chain', 'inet', this.table, 'forward']);
    } catch {
      await runCmd('nft', [
        'add', 'chain', 'inet', this.table, 'forward',
        '{', 'type', 'filter', 'hook', 'forward', 'priority', '-10', ';', 'policy', 'accept', ';', '}',
      ]);
    }
  }

  setNames(proxyId) {
    const shortId = sanitizeId(proxyId);
    return {
      allow4: `a4_${shortId}`,
      allow6: `a6_${shortId}`,
      ban4: `b4_${shortId}`,
      ban6: `b6_${shortId}`,
      ipset4: `ps_${shortId}_a4`,
      ipset6: `ps_${shortId}_a6`,
    };
  }

  async syncProxyRules(proxy) {
    if (!proxy || proxy.type !== 'backendproxy') return { ok: true, driver: this.driver };
    const tcpPorts = (proxy.runningTcpPorts || []).filter((p) => p >= 1 && p <= 65535);
    const udpPorts = (proxy.runningUdpPorts || []).filter((p) => p >= 1 && p <= 65535);

    if (this.driver === 'mock') {
      return { ok: true, driver: 'mock', tcpPorts, udpPorts };
    }

    if (this.driver === 'nftables') {
      await this.ensureNftTable();
      const s = this.setNames(proxy.id);
      const timeout = `${config.kernelIpTimeout}s`;
      const banTimeout = `${config.banSeconds}s`;

      // Ensure sets exist
      for (const [name, type, to] of [
        [s.allow4, 'ipv4_addr', timeout],
        [s.allow6, 'ipv6_addr', timeout],
        [s.ban4, 'ipv4_addr', banTimeout],
        [s.ban6, 'ipv6_addr', banTimeout],
      ]) {
        try {
          await runCmd('nft', ['list', 'set', 'inet', this.table, name]);
        } catch {
          await runCmd('nft', [
            'add', 'set', 'inet', this.table, name,
            '{', 'type', type, ';', 'flags', 'timeout', ';', 'timeout', to, ';', '}',
          ]);
        }
      }

      // Create/flush dedicated sub-chain for this backendproxy
      const chainName = `prx_${sanitizeId(proxy.id)}`;
      try {
        await runCmd('nft', ['list', 'chain', 'inet', this.table, chainName]);
        await runCmd('nft', ['flush', 'chain', 'inet', this.table, chainName]);
      } catch {
        await runCmd('nft', ['add', 'chain', 'inet', this.table, chainName]);
      }

      // Build rules strictly scoped to ONLY the configured running ports.
      // No other port on the host (SSH, panel, plugin API, etc.) is ever touched.
      const rateLimit = config.rateLimitPerIp;
      const burst = String(config.rateLimitBurst);
      const maxConn = String(config.maxConnPerIp);

      for (const port of tcpPorts) {
        const p = String(port);
        // 1. Established/related on this running port always allowed
        await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', p, 'ct', 'state', 'established,related', 'accept']);
        // 2. Temp-banned violators dropped ONLY on this running port
        await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', p, 'ip', 'saddr', `@${s.ban4}`, 'drop']);
        await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'tcp', 'dport', p, 'ip6', 'saddr', `@${s.ban6}`, 'drop']);

        // 3. IPv4: allowlist -> concurrent conn limit -> rate limit (temp ban on flood) -> accept
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'tcp', 'dport', p,
          'ip', 'saddr', `@${s.allow4}`,
          'ct', 'count', 'over', maxConn, 'drop',
        ]);
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'tcp', 'dport', p,
          'ip', 'saddr', `@${s.allow4}`,
          'limit', 'rate', 'over', rateLimit, 'burst', burst, 'packets',
          'add', `@${s.ban4}`, '{', 'ip', 'saddr', 'timeout', banTimeout, '}', 'drop',
        ]);
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'tcp', 'dport', p,
          'ip', 'saddr', `@${s.allow4}`, 'accept',
        ]);

        // 4. IPv6: allowlist -> concurrent conn limit -> rate limit (temp ban on flood) -> accept
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'tcp', 'dport', p,
          'ip6', 'saddr', `@${s.allow6}`,
          'ct', 'count', 'over', maxConn, 'drop',
        ]);
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'tcp', 'dport', p,
          'ip6', 'saddr', `@${s.allow6}`,
          'limit', 'rate', 'over', rateLimit, 'burst', burst, 'packets',
          'add', `@${s.ban6}`, '{', 'ip6', 'saddr', 'timeout', banTimeout, '}', 'drop',
        ]);
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'tcp', 'dport', p,
          'ip6', 'saddr', `@${s.allow6}`, 'accept',
        ]);

        // 5. Default DROP on this running port only
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'tcp', 'dport', p, 'drop',
        ]);
      }

      for (const port of udpPorts) {
        const p = String(port);
        await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', p, 'ct', 'state', 'established,related', 'accept']);
        await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', p, 'ip', 'saddr', `@${s.ban4}`, 'drop']);
        await runCmd('nft', ['add', 'rule', 'inet', this.table, chainName, 'udp', 'dport', p, 'ip6', 'saddr', `@${s.ban6}`, 'drop']);
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'udp', 'dport', p,
          'ip', 'saddr', `@${s.allow4}`, 'accept',
        ]);
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'udp', 'dport', p,
          'ip6', 'saddr', `@${s.allow6}`, 'accept',
        ]);
        await runCmd('nft', [
          'add', 'rule', 'inet', this.table, chainName,
          'udp', 'dport', p, 'drop',
        ]);
      }

      // Ensure jump rule exists in BOTH input (host-mode) AND forward (Docker/Pterodactyl) chains
      for (const hookChain of ['input', 'forward']) {
        const hookRules = await runCmd('nft', ['list', 'chain', 'inet', this.table, hookChain]);
        if (!hookRules.includes(`jump ${chainName}`)) {
          await runCmd('nft', ['add', 'rule', 'inet', this.table, hookChain, 'jump', chainName]);
        }
      }

      return { ok: true, driver: 'nftables', tcpPorts, udpPorts };
    }

    if (this.driver === 'ipset') {
      const s = this.setNames(proxy.id);
      for (const [setName, family] of [
        [s.ipset4, 'inet'],
        [s.ipset6, 'inet6'],
      ]) {
        await runCmd('ipset', [
          'create', setName, 'hash:ip', 'family', family,
          'timeout', String(config.kernelIpTimeout), '-exist',
        ]);
      }
      // Best-effort iptables rules for configured ports (idempotent via -C check)
      for (const port of tcpPorts) {
        await this.ensureIptablesRule('iptables', 'tcp', port, s.ipset4);
        await this.ensureIptablesRule('ip6tables', 'tcp', port, s.ipset6);
      }
      for (const port of udpPorts) {
        await this.ensureIptablesRule('iptables', 'udp', port, s.ipset4);
        await this.ensureIptablesRule('ip6tables', 'udp', port, s.ipset6);
      }
      return { ok: true, driver: 'ipset', tcpPorts, udpPorts };
    }

    return { ok: true, driver: this.driver };
  }

  async ensureIptablesRule(bin, proto, port, setName) {
    // Apply on INPUT (host-mode) AND DOCKER-USER (if present, for Pterodactyl/Docker)
    const chains = ['INPUT'];
    try {
      await runCmd(bin, ['-L', 'DOCKER-USER', '-n']);
      chains.push('DOCKER-USER');
    } catch {
      // Docker not installed
    }
    for (const chain of chains) {
      const acceptArgs = ['-I', chain, '1', '-p', proto, '--dport', String(port), '-m', 'set', '--match-set', setName, 'src', '-j', 'ACCEPT'];
      const estArgs = ['-I', chain, '1', '-p', proto, '--dport', String(port), '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'];
      const dropArgs = ['-A', chain, '-p', proto, '--dport', String(port), '-j', 'DROP'];
      try {
        await runCmd(bin, ['-C', ...acceptArgs.slice(2)]);
      } catch {
        await runCmd(bin, acceptArgs);
      }
      try {
        await runCmd(bin, ['-C', ...estArgs.slice(2)]);
      } catch {
        await runCmd(bin, estArgs);
      }
      try {
        await runCmd(bin, ['-C', ...dropArgs.slice(2)]);
      } catch {
        await runCmd(bin, dropArgs);
      }
    }
  }

  async allowIp(proxy, rawIp) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) throw new Error(`Invalid IP address: ${rawIp}`);
    const { ip, family } = parsed;

    if (!this.proxyIpRefs.has(proxy.id)) {
      this.proxyIpRefs.set(proxy.id, new Map());
    }
    const refs = this.proxyIpRefs.get(proxy.id);
    refs.set(ip, { family, updatedAt: Date.now() });

    if (this.driver === 'mock') {
      return { ok: true, driver: 'mock', ip, action: 'ADD' };
    }

    const s = this.setNames(proxy.id);
    if (this.driver === 'nftables') {
      const setName = family === 6 ? s.allow6 : s.allow4;
      const elem = `{ ${ip} timeout ${config.kernelIpTimeout}s }`;
      await runCmd('nft', ['add', 'element', 'inet', this.table, setName, elem]);
      return { ok: true, driver: 'nftables', ip, set: setName, action: 'ADD' };
    }

    if (this.driver === 'ipset') {
      const setName = family === 6 ? s.ipset6 : s.ipset4;
      await runCmd('ipset', ['add', setName, ip, 'timeout', String(config.kernelIpTimeout), '-exist']);
      return { ok: true, driver: 'ipset', ip, set: setName, action: 'ADD' };
    }

    return { ok: true, driver: this.driver, ip, action: 'ADD' };
  }

  async removeIp(proxy, rawIp) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) return { ok: false, ip: rawIp, error: 'Invalid IP' };
    const { ip, family } = parsed;

    const refs = this.proxyIpRefs.get(proxy.id);
    if (refs) refs.delete(ip);

    if (this.driver === 'mock') {
      return { ok: true, driver: 'mock', ip, action: 'REMOVE' };
    }

    const s = this.setNames(proxy.id);
    if (this.driver === 'nftables') {
      const setName = family === 6 ? s.allow6 : s.allow4;
      try {
        await runCmd('nft', ['delete', 'element', 'inet', this.table, setName, `{ ${ip} }`]);
      } catch {
        // Ignore if already expired/absent
      }
      return { ok: true, driver: 'nftables', ip, set: setName, action: 'REMOVE' };
    }

    if (this.driver === 'ipset') {
      const setName = family === 6 ? s.ipset6 : s.ipset4;
      try {
        await runCmd('ipset', ['del', setName, ip]);
      } catch {
        // Ignore if already expired/absent
      }
      return { ok: true, driver: 'ipset', ip, set: setName, action: 'REMOVE' };
    }

    return { ok: true, driver: this.driver, ip, action: 'REMOVE' };
  }

  async blockIpPermanent(proxy, rawIp) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) throw new Error(`Invalid IP address: ${rawIp}`);
    const { ip, family } = parsed;

    await this.removeIp(proxy, ip);

    if (this.driver === 'mock') {
      return { ok: true, driver: 'mock', ip, action: 'PERM_BLOCK' };
    }

    const s = this.setNames(proxy.id);
    if (this.driver === 'nftables') {
      const setName = family === 6 ? s.ban6 : s.ban4;
      // 365 days kernel ban on the backend running port(s) only
      await runCmd('nft', ['add', 'element', 'inet', this.table, setName, `{ ${ip} timeout 365d }`]);
      return { ok: true, driver: 'nftables', ip, set: setName, action: 'PERM_BLOCK' };
    }

    return { ok: true, driver: this.driver, ip, action: 'PERM_BLOCK' };
  }

  async unblockIpPermanent(proxy, rawIp) {
    const parsed = normalizeIp(rawIp);
    if (!parsed) return { ok: false, ip: rawIp, error: 'Invalid IP' };
    const { ip, family } = parsed;

    if (this.driver === 'mock') {
      return { ok: true, driver: 'mock', ip, action: 'UNBLOCK' };
    }

    const s = this.setNames(proxy.id);
    if (this.driver === 'nftables') {
      const setName = family === 6 ? s.ban6 : s.ban4;
      try {
        await runCmd('nft', ['delete', 'element', 'inet', this.table, setName, `{ ${ip} }`]);
      } catch {
        // ignore if absent
      }
      return { ok: true, driver: 'nftables', ip, set: setName, action: 'UNBLOCK' };
    }

    return { ok: true, driver: this.driver, ip, action: 'UNBLOCK' };
  }

  async deleteProxyRules(proxy) {
    this.proxyIpRefs.delete(proxy.id);
    if (this.driver !== 'nftables') return;
    const chainName = `prx_${sanitizeId(proxy.id)}`;
    const s = this.setNames(proxy.id);
    for (const hookChain of ['input', 'forward']) {
      try {
        const handles = await runCmd('nft', ['-a', 'list', 'chain', 'inet', this.table, hookChain]);
        for (const line of handles.split('\n')) {
          if (line.includes(`jump ${chainName}`)) {
            const m = line.match(/handle\s+(\d+)/);
            if (m) {
              await runCmd('nft', ['delete', 'rule', 'inet', this.table, hookChain, 'handle', m[1]]);
            }
          }
        }
      } catch {
        // ignore
      }
    }
    try {
      await runCmd('nft', ['delete', 'chain', 'inet', this.table, chainName]);
    } catch {
      // ignore
    }
    for (const setName of [s.allow4, s.allow6, s.ban4, s.ban6]) {
      try {
        await runCmd('nft', ['delete', 'set', 'inet', this.table, setName]);
      } catch {
        // ignore
      }
    }
  }
}

module.exports = { FirewallManager, normalizeIp };
