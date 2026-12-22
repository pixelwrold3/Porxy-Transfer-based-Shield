require('dotenv').config();
const crypto = require('crypto');

const config = {
  panelPort: parseInt(process.env.PANEL_PORT || '3000', 10),
  pluginPort: parseInt(process.env.PLUGIN_PORT || '4000', 10),
  panelHost: process.env.PANEL_HOST || '0.0.0.0',
  pluginHost: process.env.PLUGIN_HOST || '0.0.0.0',

  adminUser: process.env.ADMIN_USER || 'admin',
  adminPass: process.env.ADMIN_PASS || 'admin123',
  jwtSecret: process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex'),

  firewallDriver: (process.env.FIREWALL_DRIVER || 'auto').toLowerCase(),
  nftTableName: process.env.NFT_TABLE_NAME || 'proxy_shield',
  rateLimitPerIp: process.env.RATE_LIMIT_PER_IP || '5/second',
  rateLimitBurst: parseInt(process.env.RATE_LIMIT_BURST || '15', 10),
  maxConnPerIp: parseInt(process.env.MAX_CONN_PER_IP || '4', 10),
  banSeconds: parseInt(process.env.BAN_SECONDS || '60', 10),
  kernelIpTimeout: parseInt(process.env.KERNEL_IP_TIMEOUT || '120', 10),

  proxyTimeoutSeconds: parseInt(process.env.PROXY_TIMEOUT_SECONDS || '45', 10),
  maxLogsPerGroup: parseInt(process.env.MAX_LOGS_PER_GROUP || '500', 10),
};

module.exports = config;
