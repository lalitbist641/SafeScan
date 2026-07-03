const express = require('express');
const userHistoryStore = require('../lib/userHistoryStore');

const router = express.Router();

router.get('/', (req, res) => {
  res.json(userHistoryStore.getForUser(req.session.userId));
});

router.delete('/', (req, res) => {
  userHistoryStore.clearForUser(req.session.userId);
  res.json({ ok: true });
});

module.exports = router;
