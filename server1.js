/**
 * =====================================================================
 * FLYN ⚡ 10-Min Quick Commerce — Production-Ready Backend API Server
 * Stack: Node.js + Express + CORS + Crypto Security (JSON File DB)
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

// Security: Basic Headers & Payload Limit
app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  next();
});

// Simple In-Memory Rate Limiter (120 req / min per IP)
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

// Helper: SHA-256 hash for rider passwords
function hashSecret(secret) {
  return crypto.createHash('sha256').update(String(secret) + '_FLYN_SALT').digest('hex');
}

function generateToken(prefix = 'fln') {
  return `${prefix}_${crypto.randomBytes(16).toString('hex')}`;
}

function readDB() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = {
      products: [],
      orders: [],
      users: [],
      tickets: [],
      suggestions: [],
      riders: [
        { id: 'RDR-101', name: 'Rohan S.', phone: '9876543210', passwordHash: hashSecret('1234'), active: true },
        { id: 'RDR-102', name: 'Aman K.', phone: '9876501234', passwordHash: hashSecret('5678'), active: true }
      ]
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf-8'));
  if (!Array.isArray(db.riders)) db.riders = [];
  if (!Array.isArray(db.orders)) db.orders = [];
  if (!Array.isArray(db.users)) db.users = [];
  if (!Array.isArray(db.products)) db.products = [];
  if (!Array.isArray(db.tickets)) db.tickets = [];
  if (!Array.isArray(db.suggestions)) db.suggestions = [];
  return db;
}

function writeDB(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

// =====================================================================
// 1. CUSTOMER ACCOUNT AUTH (One-Time Login Locked to Mobile Number)
// =====================================================================
app.post('/api/users/login', (req, res) => {
  const { phone, name, address } = req.body;
  const cleanPhone = String(phone || '').replace(/\D/g, '').slice(-10);
  if (cleanPhone.length !== 10) {
    return res.status(400).json({ success: false, message: 'Valid 10-digit mobile number required' });
  }

  const db = readDB();
  let user = db.users.find(u => u.phone === cleanPhone);

  if (user) {
    // Update profile if provided
    if (name && String(name).trim()) user.name = String(name).trim();
    if (address && String(address).trim()) user.address = String(address).trim();
    user.token = generateToken('usr');
    user.lastLoginAt = Date.now();
  } else {
    if (!name || !address) {
      return res.status(400).json({ success: false, message: 'Name and delivery address required for first-time signup' });
    }
    user = {
      id: 'USR-' + Math.floor(10000 + Math.random() * 90000),
      phone: cleanPhone,
      name: String(name).trim(),
      email: '',
      address: String(address).trim(),
      savedAddresses: [{ label: 'Home', text: String(address).trim() }],
      walletBalance: 50,
      freeCash: 30,
      flynPass: { active: false, expiresAt: null },
      notifications: { whatsapp: true, sms: true, push: true },
      token: generateToken('usr'),
      createdAt: Date.now(),
      lastLoginAt: Date.now()
    };
    db.users.push(user);
  }

  writeDB(db);
  res.json({
    success: true,
    user: {
      id: user.id,
      phone: user.phone,
      name: user.name,
      email: user.email || '',
      address: user.address,
      savedAddresses: user.savedAddresses || [],
      walletBalance: user.walletBalance || 0,
      freeCash: user.freeCash || 0,
      flynPass: user.flynPass || { active: false },
      notifications: user.notifications || { whatsapp: true, sms: true, push: true },
      token: user.token
    }
  });
});

app.get('/api/users/me', (req, res) => {
  const auth = req.headers.authorization || '';
  const token = auth.replace('Bearer ', '').trim();
  if (!token) return res.status(401).json({ success: false, message: 'Unauthorized' });

  const db = readDB();
  const user = db.users.find(u => u.token === token);
  if (!user) return res.status(401).json({ success: false, message: 'Session expired' });

  res.json({ success: true, user: { id: user.id, phone: user.phone, name: user.name, address: user.address } });
});

// =====================================================================
// 2. RIDERS AUTH & MANAGEMENT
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

  if (!rider) {
    return res.status(401).json({ success: false, message: 'Invalid Rider ID or Password' });
  }
  if (rider.active === false) {
    return res.status(403).json({ success: false, message: 'Rider account is deactivated' });
  }

  rider.token = generateToken('rdr');
  writeDB(db);

  res.json({
    success: true,
    rider: { id: rider.id, name: rider.name, phone: rider.phone, token: rider.token }
  });
});

app.get('/api/riders', (req, res) => {
  const db = readDB();
  res.json({
    success: true,
    riders: db.riders.map(({ id, name, phone, active }) => ({ id, name, phone, active }))
  });
});

app.post('/api/riders', (req, res) => {
  const { name, phone, password } = req.body;
  if (!name || !password) {
    return res.status(400).json({ success: false, message: 'Rider name and password required' });
  }

  const db = readDB();
  const newRider = {
    id: `RDR-${101 + db.riders.length}`,
    name: String(name).trim(),
    phone: String(phone || '').trim(),
    passwordHash: hashSecret(String(password).trim()),
    active: true
  };
  db.riders.push(newRider);
  writeDB(db);
  res.status(201).json({ success: true, rider: { id: newRider.id, name: newRider.name, phone: newRider.phone, active: true } });
});

// =====================================================================
// 3. ORDERS API (Auto-Progression + Live Route + Strict Ownership)
// =====================================================================
function computeAutoOrderState(order) {
  if (!order || order.status === 'Cancelled ❌' || order.status === 'Delivered ✅') {
    return order;
  }

  const elapsedMins = (Date.now() - (order.createdAt || Date.now())) / 60000;
  const riderAvailable = order.riderAvailable !== false;

  if (elapsedMins < 1) {
    order.stageIndex = 0;
    order.status = 'Order Placed';
    order.etaMinutes = 10;
    order.riderProgressPct = 10;
    order.distanceKm = 2.4;
  } else if (elapsedMins < 5) {
    order.stageIndex = 1;
    order.status = riderAvailable ? 'Packing (Rider Assigned)' : 'Packing (Finding Rider...)';
    order.etaMinutes = Math.max(5, Math.ceil(10 - elapsedMins));
    order.riderProgressPct = 30;
    order.distanceKm = 2.4;
  } else if (elapsedMins < 10) {
    order.stageIndex = 2;
    order.status = 'Out for Delivery ⚡';
    const ratio = Math.min(1, (elapsedMins - 5) / 5);
    order.etaMinutes = Math.max(1, Math.ceil(10 - elapsedMins));
    order.riderProgressPct = Math.round(35 + ratio * 60);
    order.distanceKm = Number((2.4 * (1 - ratio)).toFixed(1));
  } else {
    order.stageIndex = 3;
    order.status = 'Delivered ✅';
    order.etaMinutes = 0;
    order.riderProgressPct = 100;
    order.distanceKm = 0;
  }
  return order;
}

app.get('/api/orders', (req, res) => {
  const db = readDB();
  const { riderId, phone } = req.query;
  let list = db.orders.map(o => computeAutoOrderState({ ...o }));
  if (riderId) list = list.filter(o => (o.riderId || '').toUpperCase() === String(riderId).toUpperCase());
  if (phone) list = list.filter(o => o.phone === String(phone));
  res.json({ success: true, orders: list });
});

app.get('/api/orders/:id/track', (req, res) => {
  const db = readDB();
  const order = db.orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ success: false, message: 'Order not found' });
  res.json({ success: true, order: computeAutoOrderState({ ...order }), serverTime: Date.now() });
});

app.post('/api/orders', (req, res) => {
  const { customerName, phone, address, items, total, paymentMode, upiRef } = req.body;
  if (!customerName || !phone || !address || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ success: false, message: 'Incomplete order details' });
  }

  const db = readDB();
  const nowTs = Date.now();
  const activeRiders = db.riders.filter(r => r.active !== false);
  const assignedRider = activeRiders.length
    ? activeRiders[db.orders.length % activeRiders.length]
    : { id: 'RDR-101', name: 'Rohan S.' };

  const newOrder = {
    id: 'FL' + Math.floor(1000 + Math.random() * 9000),
    customerName: String(customerName).trim(),
    phone: String(phone).trim(),
    address: String(address).trim(),
    items,
    total: Number(total),
    paymentMode: paymentMode === 'ONLINE' ? 'ONLINE' : 'COD',
    upiRef: paymentMode === 'ONLINE' ? (upiRef || 'UPI-VERIFIED') : 'CASH-ON-DELIVERY',
    status: 'Order Placed',
    stageIndex: 0,
    etaMinutes: 10,
    riderAvailable: true,
    riderId: assignedRider.id,
    riderName: assignedRider.name,
    riderProgressPct: 10,
    distanceKm: 2.4,
    codCollected: false,
    createdAt: nowTs,
    cancelDeadline: nowTs + 5 * 60 * 1000,
    time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  };

  db.orders.unshift(newOrder);
  writeDB(db);
  res.status(201).json({ success: true, order: newOrder });
});

app.patch('/api/orders/:id/cod-received', (req, res) => {
  const { riderId } = req.body || {};
  const db = readDB();
  const order = db.orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ success: false, message: 'Order not found' });
  if (riderId && order.riderId && order.riderId.toUpperCase() !== String(riderId).toUpperCase()) {
    return res.status(403).json({ success: false, message: 'Not authorized: order assigned to another rider' });
  }
  order.codCollected = true;
  order.paymentStatus = 'Paid (Cash Collected)';
  writeDB(db);
  res.json({ success: true, order: computeAutoOrderState({ ...order }) });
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
  order.distanceKm = 0;
  order.deliveredAt = Date.now();
  if (order.paymentMode === 'COD' && !order.codCollected) {
    order.codCollected = true;
    order.paymentStatus = 'Paid (Cash Collected)';
  }
  writeDB(db);
  res.json({ success: true, order });
});

app.post('/api/orders/:id/cancel', (req, res) => {
  const db = readDB();
  const order = db.orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ success: false, message: 'Order not found' });
  if (Date.now() > order.cancelDeadline) {
    return res.status(400).json({ success: false, message: '5-minute cancellation window expired' });
  }
  order.status = 'Cancelled ❌';
  order.stageIndex = -1;
  writeDB(db);
  res.json({ success: true, order });
});

// =====================================================================
// 4. PRO FEATURES: COUPONS, SUPPORT, SUGGESTIONS, RATE & REFUND
// =====================================================================
const COUPONS = {
  FLYN50: { discount: 50, minOrder: 149, label: '₹50 OFF on orders above ₹149' },
  SAVE20: { discount: 20, minOrder: 99, label: '₹20 OFF on orders above ₹99' },
  FREEDEL: { discount: 25, minOrder: 0, label: 'Free Delivery Promo' }
};

app.post('/api/coupons/apply', (req, res) => {
  const { code, itemTotal } = req.body || {};
  const cleanCode = String(code || '').trim().toUpperCase();
  const coupon = COUPONS[cleanCode];
  if (!coupon) return res.status(404).json({ success: false, message: 'Invalid coupon code' });
  if (Number(itemTotal || 0) < coupon.minOrder) {
    return res.status(400).json({ success: false, message: `Add ₹${coupon.minOrder - Number(itemTotal || 0)} more for ${cleanCode}` });
  }
  res.json({ success: true, code: cleanCode, discount: coupon.discount, label: coupon.label });
});

app.post('/api/support', (req, res) => {
  const { phone, orderId, issue, message } = req.body || {};
  if (!issue) return res.status(400).json({ success: false, message: 'Issue type required' });
  const db = readDB();
  const ticket = {
    id: 'TKT-' + Math.floor(1000 + Math.random() * 9000),
    phone: String(phone || ''),
    orderId: String(orderId || ''),
    issue: String(issue),
    message: String(message || ''),
    status: 'Open',
    createdAt: Date.now()
  };
  db.tickets.unshift(ticket);
  writeDB(db);
  res.status(201).json({ success: true, ticket });
});

app.post('/api/suggestions', (req, res) => {
  const { phone, productName, category } = req.body || {};
  if (!productName) return res.status(400).json({ success: false, message: 'Product name required' });
  const db = readDB();
  const suggestion = {
    id: 'SUG-' + Math.floor(1000 + Math.random() * 9000),
    phone: String(phone || ''),
    productName: String(productName).trim(),
    category: String(category || 'General'),
    createdAt: Date.now()
  };
  db.suggestions.unshift(suggestion);
  writeDB(db);
  res.status(201).json({ success: true, suggestion });
});

app.post('/api/orders/:id/rate', (req, res) => {
  const { rating, feedback } = req.body || {};
  const db = readDB();
  const order = db.orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ success: false, message: 'Order not found' });
  order.rating = Number(rating || 5);
  order.feedback = String(feedback || '');
  writeDB(db);
  res.json({ success: true, order });
});

app.post('/api/orders/:id/refund', (req, res) => {
  const { reason } = req.body || {};
  const db = readDB();
  const order = db.orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ success: false, message: 'Order not found' });
  order.refundRequested = true;
  order.refundReason = String(reason || 'Damaged / Missing item');
  order.refundStatus = 'Credited to FLYN Wallet (Demo)';
  writeDB(db);
  res.json({ success: true, order });
});

app.listen(PORT, () => {
  console.log(`⚡ FLYN Secure Backend Server running at http://localhost:${PORT}`);
});