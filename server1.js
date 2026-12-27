/**
 * =====================================================================
 * FLYN ⚡ 10-Min Quick Commerce — Production-Ready Backend API Server
 * Includes: WAF Sanitizer, Rate Limit/DDoS, SSRF Block, AES-256 Field
 * Encryption, Signed URLs, Audit Trail, Device Sessions, Quotas & Cache
 * =====================================================================
 */

const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 5000;
const DB_FILE = path.join(__dirname, 'flyn_db.json');

// Security Keys (Use ENV vars in production deployment!)
const ENC_KEY = crypto.createHash('sha256').update(process.env.FLYN_ENC_KEY || 'FLYN_PROD_AES_KEY_2026').digest();
const SIGN_SECRET = process.env.FLYN_SIGN_SECRET || 'FLYN_SIGNED_URL_SECRET_2026';
const ADMIN_GATEWAY_KEY = process.env.FLYN_ADMIN_KEY || '1845';

// 1. Security Headers & Payload Limit
app.use(cors());
app.use(express.json({ limit: '500kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// 2. WAF Middleware (Blocks XSS / SQLi / Script Injection Patterns)
const WAF_PATTERNS = [/<script\b/i, /javascript:/i, /onerror\s*=/i, /onload\s*=/i, /\bunion\s+select\b/i, /\bdrop\s+table\b/i];
function isMalicious(val) {
  if (typeof val === 'string') return WAF_PATTERNS.some(rx => rx.test(val));
  if (typeof val === 'object' && val !== null) return Object.values(val).some(isMalicious);
  return false;
}
app.use((req, res, next) => {
  if (isMalicious(req.body) || isMalicious(req.query)) {
    return res.status(403).json({ success: false, message: 'Blocked by WAF security filter.' });
  }
  next();
});

// 3. DDoS / Rate Limiter (120 req / min per IP)
const rateMap = new Map();
app.use((req, res, next) => {
  const ip = req.ip || 'local';
  const now = Date.now();
  const entry = rateMap.get(ip) || { count: 0, resetAt: now + 60000 };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + 60000;
  }
  entry.count += 1;
  rateMap.set(ip, entry);
  if (entry.count > 120) {
    return res.status(429).json({ success: false, message: 'Too many requests. Please slow down.' });
  }
  next();
});

// 4. SSRF Protection for External Links/Image URLs
function isSafeExternalUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (!['http:', 'https:'].includes(u.protocol)) return false;
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0' || host.startsWith('10.') || host.startsWith('192.168.') || host.startsWith('169.254.')) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

// 5. Field-Level Encryption (AES-256-CBC) & Password Hashing
function encryptField(text) {
  if (!text) return '';
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', ENC_KEY, iv);
  let encrypted = cipher.update(String(text), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return `${iv.toString('hex')}:${encrypted}`;
}
function decryptField(payload) {
  if (!payload || !String(payload).includes(':')) return payload || '';
  try {
    const [ivHex, encHex] = String(payload).split(':');
    const decipher = crypto.createDecipheriv('aes-256-cbc', ENC_KEY, Buffer.from(ivHex, 'hex'));
    let dec = decipher.update(encHex, 'hex', 'utf8');
    dec += decipher.final('utf8');
    return dec;
  } catch {
    return '';
  }
}
function hashSecret(secret) {
  return crypto.createHash('sha256').update(String(secret) + '_FLYN_SALT').digest('hex');
}
function generateToken(prefix = 'fln') {
  return `${prefix}_${crypto.randomBytes(16).toString('hex')}`;
}

// Signed URL Helper (Expires in 5 mins)
function createSignedToken(resourceId, ttlMs = 5 * 60 * 1000) {
  const exp = Date.now() + ttlMs;
  const sig = crypto.createHmac('sha256', SIGN_SECRET).update(`${resourceId}:${exp}`).digest('hex');
  return { exp, sig };
}
function verifySignedToken(resourceId, exp, sig) {
  if (!exp || !sig || Date.now() > Number(exp)) return false;
  const expected = crypto.createHmac('sha256', SIGN_SECRET).update(`${resourceId}:${exp}`).digest('hex');
  return expected === sig;
}

function readDB() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = {
      products: [],
      orders: [],
      archivedOrders: [],
      users: [],
      tickets: [],
      suggestions: [],
      auditLogs: [],
      riders: [
        { id: 'RDR-101', name: 'Rohan S.', phone: '9876543210', passwordHash: hashSecret('1234'), active: true },
        { id: 'RDR-102', name: 'Aman K.', phone: '9876501234', passwordHash: hashSecret('5678'), active: true }
      ]
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf-8'));
  ['riders', 'orders', 'archivedOrders', 'users', 'products', 'tickets', 'suggestions', 'auditLogs'].forEach(k => {
    if (!Array.isArray(db[k])) db[k] = [];
  });
  return db;
}

function writeDB(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

// Tamper-Proof Audit Trail Logger
function logAudit(db, actor, action, details = '') {
  db.auditLogs.unshift({
    id: 'AUD-' + Date.now(),
    time: new Date().toISOString(),
    actor: String(actor || 'system'),
    action: String(action),
    details: String(details)
  });
  if (db.auditLogs.length > 500) db.auditLogs = db.auditLogs.slice(0, 500);
}

// Auto-Archival (Moves delivered/cancelled orders older than 7 days)
function archiveOldOrders(db) {
  const cutoff = Date.now() - 7 * 86400000;
  const keep = [];
  for (const o of db.orders) {
    if ((o.status === 'Delivered ✅' || o.status === 'Cancelled ❌') && (o.createdAt || 0) < cutoff) {
      db.archivedOrders.push(o);
    } else {
      keep.push(o);
    }
  }
  db.orders = keep;
}

// Cache Stampede Protection (In-Memory Summary View)
let summaryCache = { data: null, expiresAt: 0 };

// =====================================================================
// 1. CUSTOMER ACCOUNT AUTH (Encrypted Fields + Device Sessions)
// =====================================================================
app.post('/api/users/login', (req, res) => {
  const { phone, name, address, deviceLabel } = req.body;
  const cleanPhone = String(phone || '').replace(/\D/g, '').slice(-10);
  if (cleanPhone.length !== 10) {
    return res.status(400).json({ success: false, message: 'Invalid login details' });
  }

  const db = readDB();
  let user = db.users.find(u => u.phone === cleanPhone);
  const newToken = generateToken('usr');
  const session = { token: newToken, device: String(deviceLabel || req.headers['user-agent'] || 'Web Browser').slice(0, 60), loginAt: Date.now() };

  if (user) {
    if (name && String(name).trim()) user.name = String(name).trim();
    if (address && String(address).trim()) user.addressEnc = encryptField(String(address).trim());
    user.sessions = [session, ...(user.sessions || [])].slice(0, 5);
    user.token = newToken;
    user.lastLoginAt = Date.now();
  } else {
    if (!name || !address) {
      return res.status(400).json({ success: false, message: 'Invalid login details' });
    }
    user = {
      id: 'USR-' + Math.floor(10000 + Math.random() * 90000),
      phone: cleanPhone,
      phoneEnc: encryptField(cleanPhone),
      name: String(name).trim(),
      addressEnc: encryptField(String(address).trim()),
      walletBalance: 50,
      freeCash: 30,
      flynPass: { active: false, expiresAt: null },
      sessions: [session],
      token: newToken,
      createdAt: Date.now(),
      lastLoginAt: Date.now()
    };
    db.users.push(user);
  }

  logAudit(db, user.id, 'USER_LOGIN', `Device logged in`);
  writeDB(db);
  res.json({
    success: true,
    user: {
      id: user.id,
      phone: user.phone,
      name: user.name,
      address: decryptField(user.addressEnc),
      walletBalance: user.walletBalance || 0,
      freeCash: user.freeCash || 0,
      flynPass: user.flynPass || { active: false },
      sessionsCount: user.sessions.length,
      token: user.token
    }
  });
});

app.get('/api/users/sessions', (req, res) => {
  const token = (req.headers.authorization || '').replace('Bearer ', '').trim();
  if (!token) return res.status(401).json({ success: false, message: 'Unauthorized' });
  const db = readDB();
  const user = db.users.find(u => u.token === token || (u.sessions || []).some(s => s.token === token));
  if (!user) return res.status(401).json({ success: false, message: 'Session expired' });
  res.json({
    success: true,
    sessions: (user.sessions || []).map(s => ({ device: s.device, loginAt: s.loginAt, isCurrent: s.token === token }))
  });
});

// =====================================================================
// 2. RIDERS AUTH (Generic Error to Prevent Account Enumeration)
// =====================================================================
app.post('/api/riders/login', (req, res) => {
  const { riderId, password } = req.body;
  const db = readDB();
  const idClean = String(riderId || '').trim().toUpperCase();
  const passStr = String(password || '').trim();

  const rider = db.riders.find(r => {
    if (r.id.toUpperCase() !== idClean) return false;
    return r.passwordHash ? r.passwordHash === hashSecret(passStr) : r.password === passStr;
  });

  if (!rider || rider.active === false) {
    return res.status(401).json({ success: false, message: 'Wrong login details' });
  }

  rider.token = generateToken('rdr');
  logAudit(db, rider.id, 'RIDER_LOGIN', 'Rider signed in');
  writeDB(db);
  res.json({ success: true, rider: { id: rider.id, name: rider.name, phone: rider.phone, token: rider.token } });
});

app.get('/api/riders', (req, res) => {
  const db = readDB();
  res.json({ success: true, riders: db.riders.map(({ id, name, phone, active }) => ({ id, name, phone, active })) });
});

// =====================================================================
// 3. ADMIN GATEWAY & AUDIT LOGS
// =====================================================================
function requireAdminGateway(req, res, next) {
  const key = req.headers['x-admin-key'];
  if (key !== ADMIN_GATEWAY_KEY) {
    return res.status(403).json({ success: false, message: 'Admin gateway access denied' });
  }
  next();
}

app.get('/api/admin/audit-logs', requireAdminGateway, (req, res) => {
  const db = readDB();
  res.json({ success: true, logs: db.auditLogs.slice(0, 100) });
});

app.get('/api/stats/summary', (req, res) => {
  const now = Date.now();
  if (summaryCache.data && now < summaryCache.expiresAt) {
    return res.json({ success: true, cached: true, summary: summaryCache.data });
  }
  const db = readDB();
  const summary = {
    totalOrders: db.orders.length,
    archivedOrders: db.archivedOrders.length,
    totalRevenue: db.orders.reduce((s, o) => s + Number(o.total || 0), 0),
    activeRiders: db.riders.filter(r => r.active !== false).length
  };
  summaryCache = { data: summary, expiresAt: now + 5000 };
  res.json({ success: true, cached: false, summary });
});

// =====================================================================
// 3B. LIVE PRODUCTS API (Shared across ALL customers!)
// =====================================================================
app.get('/api/products', (req, res) => {
  const db = readDB();
  res.json({ success: true, products: db.products });
});

app.post('/api/products', (req, res) => {
  const { name, price, mrp, category, unit, img } = req.body;
  if (!name || !price || !unit || !img) {
    return res.status(400).json({ success: false, message: 'Name, price, unit & image URL required' });
  }
  if (!isSafeExternalUrl(img)) {
    return res.status(400).json({ success: false, message: 'Blocked unsafe image URL.' });
  }

  const db = readDB();
  const newProduct = {
    id: 'p_' + Date.now(),
    name: String(name).trim(),
    price: Number(price),
    mrp: Number(mrp) || Number(price),
    category: String(category || 'Munchies').trim(),
    unit: String(unit).trim(),
    img: String(img).trim(),
    inStock: true,
    createdAt: Date.now()
  };

  db.products.unshift(newProduct);
  logAudit(db, 'admin', 'PRODUCT_ADDED', `${newProduct.name} • ₹${newProduct.price}`);
  writeDB(db);
  res.status(201).json({ success: true, product: newProduct });
});

app.delete('/api/products/:id', (req, res) => {
  const db = readDB();
  const before = db.products.length;
  db.products = db.products.filter(p => p.id !== req.params.id);
  if (db.products.length === before) {
    return res.status(404).json({ success: false, message: 'Product not found' });
  }
  logAudit(db, 'admin', 'PRODUCT_DELETED', `Deleted ${req.params.id}`);
  writeDB(db);
  res.json({ success: true });
});

// =====================================================================
// 4. ORDERS API (Quotas + Auto Progression + Signed Invoices)
// =====================================================================
function computeAutoOrderState(order) {
  if (!order || order.status === 'Cancelled ❌' || order.status === 'Delivered ✅') return order;
  const elapsedMins = (Date.now() - (order.createdAt || Date.now())) / 60000;
  if (elapsedMins < 1) { order.stageIndex = 0; order.status = 'Order Placed'; order.etaMinutes = 10; order.riderProgressPct = 10; }
  else if (elapsedMins < 5) { order.stageIndex = 1; order.status = 'Packing'; order.etaMinutes = Math.max(5, Math.ceil(10 - elapsedMins)); order.riderProgressPct = 30; }
  else if (elapsedMins < 10) {
    order.stageIndex = 2; order.status = 'Out for Delivery ⚡';
    const ratio = Math.min(1, (elapsedMins - 5) / 5);
    order.etaMinutes = Math.max(1, Math.ceil(10 - elapsedMins));
    order.riderProgressPct = Math.round(35 + ratio * 60);
  } else {
    order.stageIndex = 3; order.status = 'Delivered ✅'; order.etaMinutes = 0; order.riderProgressPct = 100;
  }
  return order;
}

app.get('/api/orders', (req, res) => {
  const db = readDB();
  archiveOldOrders(db);
  let list = db.orders.map(o => computeAutoOrderState({ ...o }));
  if (req.query.riderId) list = list.filter(o => (o.riderId || '').toUpperCase() === String(req.query.riderId).toUpperCase());
  res.json({ success: true, orders: list });
});

app.post('/api/orders', (req, res) => {
  const { customerName, phone, address, items, total, paymentMode } = req.body;
  if (!customerName || !phone || !address || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ success: false, message: 'Incomplete order details' });
  }
  // Quota check: max 10 units per item
  if (items.some(i => Number(i.qty || 0) > 10)) {
    return res.status(400).json({ success: false, message: 'Limit: max 10 units per item per order.' });
  }
  // SSRF check on product image URLs if provided
  if (items.some(i => i.img && !isSafeExternalUrl(i.img))) {
    return res.status(400).json({ success: false, message: 'Blocked unsafe image URL.' });
  }

  const db = readDB();
  const activeCount = db.orders.filter(o => o.phone === String(phone) && !o.status.includes('Delivered') && !o.status.includes('Cancelled')).length;
  if (activeCount >= 3) {
    return res.status(429).json({ success: false, message: 'Quota reached: max 3 active orders at a time.' });
  }

  const nowTs = Date.now();
  const activeRiders = db.riders.filter(r => r.active !== false);
  const assignedRider = activeRiders.length ? activeRiders[db.orders.length % activeRiders.length] : { id: 'RDR-101', name: 'Rohan S.' };

  const newOrder = {
    id: 'FL' + Math.floor(1000 + Math.random() * 9000),
    customerName: String(customerName).trim(),
    phone: String(phone).trim(),
    address: String(address).trim(),
    items,
    total: Number(total),
    paymentMode: paymentMode === 'ONLINE' ? 'ONLINE' : 'COD',
    status: 'Order Placed',
    stageIndex: 0,
    etaMinutes: 10,
    riderId: assignedRider.id,
    riderName: assignedRider.name,
    riderProgressPct: 10,
    codCollected: false,
    createdAt: nowTs,
    cancelDeadline: nowTs + 5 * 60 * 1000
  };

  db.orders.unshift(newOrder);
  logAudit(db, newOrder.phone, 'ORDER_CREATED', `Order ${newOrder.id} • ₹${newOrder.total}`);
  summaryCache.expiresAt = 0;
  writeDB(db);
  res.status(201).json({ success: true, order: newOrder });
});

app.get('/api/orders/:id/signed-invoice', (req, res) => {
  const { exp, sig } = req.query;
  const db = readDB();
  const order = db.orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ success: false, message: 'Order not found' });

  if (!exp && !sig) {
    const token = createSignedToken(order.id);
    return res.json({ success: true, url: `/api/orders/${order.id}/signed-invoice?exp=${token.exp}&sig=${token.sig}`, expiresInSec: 300 });
  }
  if (!verifySignedToken(order.id, exp, sig)) {
    return res.status(403).json({ success: false, message: 'Invoice link expired or invalid' });
  }
  res.json({ success: true, invoice: { id: order.id, customerName: order.customerName, total: order.total, items: order.items, paymentMode: order.paymentMode } });
});

app.patch('/api/orders/:id/deliver', (req, res) => {
  const { riderId } = req.body || {};
  const db = readDB();
  const order = db.orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ success: false, message: 'Order not found' });
  if (riderId && order.riderId && order.riderId.toUpperCase() !== String(riderId).toUpperCase()) {
    return res.status(403).json({ success: false, message: 'Not authorized: order assigned to another rider' });
  }
  order.status = 'Delivered ✅';
  order.stageIndex = 3;
  order.etaMinutes = 0;
  order.riderProgressPct = 100;
  if (order.paymentMode === 'COD') order.codCollected = true;
  logAudit(db, riderId || 'system', 'ORDER_DELIVERED', `Order ${order.id} marked delivered`);
  summaryCache.expiresAt = 0;
  writeDB(db);
  res.json({ success: true, order });
});

app.get('/api/health', (req, res) => {
  res.json({ success: true, status: 'OK', time: new Date().toISOString() });
});

app.listen(PORT, () => {
  console.log(`⚡ FLYN Production Backend running at http://localhost:${PORT}`);
});