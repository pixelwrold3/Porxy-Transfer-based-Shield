const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const config = require('./config');

// Pre-hash admin password from .env at startup (constant-time bcrypt compare)
const adminPassHash = bcrypt.hashSync(config.adminPass, 10);

function verifyCredentials(username, password) {
  if (!username || !password) return false;
  if (username !== config.adminUser) return false;
  return bcrypt.compareSync(password, adminPassHash);
}

function signToken(username) {
  return jwt.sign({ sub: username, role: 'admin' }, config.jwtSecret, { expiresIn: '24h' });
}

function requireAdmin(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : null;
  if (!token) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    const payload = jwt.verify(token, config.jwtSecret);
    req.user = payload;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function verifyWsToken(token) {
  if (!token) return null;
  try {
    return jwt.verify(token, config.jwtSecret);
  } catch {
    return null;
  }
}

module.exports = {
  verifyCredentials,
  signToken,
  requireAdmin,
  verifyWsToken,
};
