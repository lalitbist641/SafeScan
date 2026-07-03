const express = require('express');
const userStore = require('../lib/userStore');

const router = express.Router();

function startSession(req, user, callback) {
  req.session.regenerate((err) => {
    if (err) return callback(err);
    req.session.userId = user.id;
    req.session.username = user.username;
    callback(null);
  });
}

router.post('/register', (req, res) => {
  const { username, password } = req.body || {};
  let user;
  try {
    user = userStore.register(username, password);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
  startSession(req, user, (err) => {
    if (err) return res.status(500).json({ error: 'Failed to start session' });
    res.json({ username: user.username });
  });
});

router.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = userStore.verifyCredentials(username, password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  startSession(req, user, (err) => {
    if (err) return res.status(500).json({ error: 'Failed to start session' });
    res.json({ username: user.username });
  });
});

router.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.json({ ok: true });
  });
});

router.get('/me', (req, res) => {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Not logged in' });
  }
  res.json({ username: req.session.username });
});

module.exports = router;
