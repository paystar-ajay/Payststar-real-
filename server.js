require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const Razorpay = require('razorpay');
const { data, save } = require('./db');

const {
  RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET, JWT_SECRET,
} = process.env;
if (!RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET || !JWT_SECRET) {
  console.error('.env / Secrets me RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET aur JWT_SECRET daalein.');
  process.exit(1);
}
const rzp = new Razorpay({ key_id: RAZORPAY_KEY_ID, key_secret: RAZORPAY_KEY_SECRET });
const app = express();
app.set('trust proxy', 1);

const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// ---------- Webhook (raw body chahiye, isliye express.json se pehle) ----------
app.post('/api/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  if (!RAZORPAY_WEBHOOK_SECRET) return res.status(500).end();
  const sig = req.get('X-Razorpay-Signature') || '';
  const expected = crypto.createHmac('sha256', RAZORPAY_WEBHOOK_SECRET).update(req.body).digest('hex');
  if (!safeEqual(expected, sig)) return res.status(400).end();
  try {
    const ev = JSON.parse(req.body.toString('utf8'));
    const ent = ev.payload && ev.payload.payment && ev.payload.payment.entity;
    if (ent && (ev.event === 'payment.captured' || ev.event === 'payment.failed')) {
      const p = data.payments.find(x => x.orderId === ent.order_id);
      if (p && p.status !== 'paid') {
        p.status = ev.event === 'payment.captured' ? 'paid' : 'failed';
        p.paymentId = ent.id;
        p.updatedAt = Date.now();
        save();
      }
    }
  } catch (e) { console.error(e); }
  res.json({ ok: true });
});

app.use(express.json());
app.use(cookieParser());
// Sirf index.html dikhao (server.js / data.json bahar nahi jaani chahiye)
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

// ---------- Auth ----------
const attempts = new Map(); // ip -> {n, t}
function throttle(req, res, next) {
  const now = Date.now(), a = attempts.get(req.ip) || { n: 0, t: now };
  if (now - a.t > 15 * 60 * 1000) { a.n = 0; a.t = now; }
  a.n++; attempts.set(req.ip, a);
  if (a.n > 20) return res.status(429).json({ error: 'Bahut koshishein. 15 minute baad try karein.' });
  next();
}
function setToken(res, user) {
  const token = jwt.sign({ uid: user.id }, JWT_SECRET, { expiresIn: '7d' });
  res.cookie('token', token, {
    httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 3600 * 1000,
  });
}
function auth(req, res, next) {
  try {
    const { uid } = jwt.verify(req.cookies.token, JWT_SECRET);
    const user = data.users.find(u => u.id === uid);
    if (!user) throw new Error('no user');
    req.user = user; next();
  } catch (e) { res.status(401).json({ error: 'Pehle login karein' }); }
}

app.post('/api/signup', throttle, async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 60);
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({ error: 'Sahi naam aur email daalein' });
  if (password.length < 8) return res.status(400).json({ error: 'Password kam se kam 8 akshar ka ho' });
  if (data.users.some(u => u.email === email)) return res.status(409).json({ error: 'Ye email pehle se registered hai' });
  const user = { id: crypto.randomUUID(), name, email, hash: await bcrypt.hash(password, 10), createdAt: Date.now() };
  data.users.push(user); save(); setToken(res, user);
  res.json({ name: user.name, email: user.email });
});

app.post('/api/login', throttle, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const user = data.users.find(u => u.email === email);
  const ok = user && await bcrypt.compare(String(req.body.password || ''), user.hash);
  if (!ok) return res.status(401).json({ error: 'Email ya password galat hai' });
  setToken(res, user);
  res.json({ name: user.name, email: user.email });
});

app.post('/api/logout', (req, res) => { res.clearCookie('token'); res.json({ ok: true }); });
app.get('/api/me', auth, (req, res) => res.json({ name: req.user.name, email: req.user.email }));

// ---------- Payments ----------
app.post('/api/order', auth, async (req, res) => {
  const amt = Number(req.body.amount);
  if (!Number.isFinite(amt) || amt < 1 || amt > 50000) {
    return res.status(400).json({ error: 'Rakam ₹1 se ₹50,000 ke beech honi chahiye' });
  }
  const note = String(req.body.note || '').slice(0, 100);
  try {
    const order = await rzp.orders.create({
      amount: Math.round(amt * 100), currency: 'INR', receipt: 'ps_' + Date.now(),
    });
    data.payments.push({
      id: crypto.randomUUID(), userId: req.user.id, orderId: order.id,
      amount: order.amount, note, status: 'created', paymentId: null, createdAt: Date.now(),
    });
    save();
    res.json({ orderId: order.id, amount: order.amount, key: RAZORPAY_KEY_ID });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Order nahi ban paya' }); }
});

app.post('/api/verify', auth, (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body || {};
  const p = data.payments.find(x => x.orderId === razorpay_order_id && x.userId === req.user.id);
  if (!p || !razorpay_payment_id || !razorpay_signature) return res.status(400).json({ verified: false });
  const expected = crypto.createHmac('sha256', RAZORPAY_KEY_SECRET)
    .update(razorpay_order_id + '|' + razorpay_payment_id).digest('hex');
  const ok = safeEqual(expected, razorpay_signature);
  if (ok && p.status !== 'paid') { p.status = 'paid'; p.paymentId = razorpay_payment_id; p.updatedAt = Date.now(); save(); }
  res.json({ verified: ok });
});

app.get('/api/payments', auth, (req, res) => {
  res.json(data.payments.filter(p => p.userId === req.user.id)
    .sort((a, b) => b.createdAt - a.createdAt)
    .map(({ orderId, paymentId, amount, note, status, createdAt }) => ({ orderId, paymentId, amount, note, status, createdAt })));
});

app.listen(process.env.PORT || 3000, () =>
  console.log('PayStar chal raha hai: http://localhost:' + (process.env.PORT || 3000)));
