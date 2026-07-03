const express = require('express');
const path = require('path');
const multer = require('multer');
const http = require('http');
const session = require('express-session');
const FileStore = require('session-file-store')(session);
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Server } = require('socket.io');

const { getOrCreateSessionSecret } = require('./lib/sessionSecret');
const { getDataDir } = require('./lib/dataDir');
const requireAuth = require('./middleware/requireAuth');

const authRoutes = require('./routes/auth');
const historyRoutes = require('./routes/history');
const scanRoutes = require('./routes/scan');
const dashboardRoutes = require('./routes/dashboard');
const reportRoutes = require('./routes/report');

const IS_PRODUCTION = process.env.NODE_ENV === 'production';

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = process.env.PORT || 3000;

// Only trust the X-Forwarded-* headers when we know a reverse proxy (nginx) is the
// sole ingress in production — trusting them in local dev would let a client spoof
// its own IP and defeat the rate limiters below.
app.set('trust proxy', IS_PRODUCTION ? 1 : false);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      ...helmet.contentSecurityPolicy.getDefaultDirectives(),
      'script-src': ["'self'", 'https://cdn.jsdelivr.net']
    }
  }
}));

const sessionMiddleware = session({
  store: new FileStore({ path: path.join(getDataDir(), 'sessions'), logFn: () => {} }),
  secret: getOrCreateSessionSecret(),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: IS_PRODUCTION,
    maxAge: 30 * 24 * 60 * 60 * 1000
  }
});

app.set('io', io);
app.use(sessionMiddleware);
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

io.use((socket, next) => {
  sessionMiddleware(socket.request, {}, next);
});
io.on('connection', (socket) => {
  const userId = socket.request.session && socket.request.session.userId;
  if (userId) socket.join(`user:${userId}`);
});

const globalApiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false
});

// Brute-force / mass-signup protection — the highest-value limiter, since these
// endpoints were previously reachable at unlimited rate.
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please try again later.' }
});

// Scans are CPU-bound (hashing, entropy, PE/import parsing) — a real DoS vector
// once reachable from the internet, so they get a tighter limit than general API use.
const scanLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many scan requests. Please try again later.' }
});

app.use('/api', globalApiLimiter);
app.use('/api/auth/login', authLimiter);
app.use('/api/auth/register', authLimiter);
app.use('/api/scan', scanLimiter);

app.use('/api/auth', authRoutes);
app.use('/api/history', requireAuth, historyRoutes);
app.use('/api/scan', requireAuth, scanRoutes);
app.use('/api/dashboard', requireAuth, dashboardRoutes);
app.use('/api/report', requireAuth, reportRoutes);

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    return res.status(400).json({ error: `Upload error: ${err.message}` });
  }
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

// In production, nginx is the only intended entry point (see deploy/nginx.conf.example) —
// binding to loopback only means port 3000 is never directly reachable from the internet,
// even if a firewall rule is missed. Local dev stays on all interfaces for convenience.
const LISTEN_HOST = IS_PRODUCTION ? '127.0.0.1' : undefined;

server.listen(PORT, LISTEN_HOST, () => {
  console.log(`SafeScan server running at http://localhost:${PORT}`);
});
