const express = require('express');
const path = require('path');
const multer = require('multer');
const http = require('http');
const session = require('express-session');
const FileStore = require('session-file-store')(session);
const { Server } = require('socket.io');

const { getOrCreateSessionSecret } = require('./lib/sessionSecret');
const { getDataDir } = require('./lib/dataDir');
const requireAuth = require('./middleware/requireAuth');

const authRoutes = require('./routes/auth');
const historyRoutes = require('./routes/history');
const scanRoutes = require('./routes/scan');
const dashboardRoutes = require('./routes/dashboard');
const reportRoutes = require('./routes/report');

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = process.env.PORT || 3000;

const sessionMiddleware = session({
  store: new FileStore({ path: path.join(getDataDir(), 'sessions'), logFn: () => {} }),
  secret: getOrCreateSessionSecret(),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', maxAge: 30 * 24 * 60 * 60 * 1000 }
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

server.listen(PORT, () => {
  console.log(`SafeScan server running at http://localhost:${PORT}`);
});
