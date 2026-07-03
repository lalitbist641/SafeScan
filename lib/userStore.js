const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { nanoid } = require('nanoid');
const { getDataDir } = require('./dataDir');

const USERS_PATH = path.join(getDataDir(), 'users.json');
const MIN_PASSWORD_LENGTH = 8;

let users = [];

function load() {
  try {
    const raw = fs.readFileSync(USERS_PATH, 'utf8');
    users = JSON.parse(raw);
    if (!Array.isArray(users)) users = [];
  } catch {
    users = [];
  }
}

function persist() {
  fs.writeFileSync(USERS_PATH, JSON.stringify(users, null, 2));
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  if (!salt || !hash) return false;
  const hashBuffer = Buffer.from(hash, 'hex');
  const candidateBuffer = crypto.scryptSync(password, salt, 64);
  if (hashBuffer.length !== candidateBuffer.length) return false;
  return crypto.timingSafeEqual(hashBuffer, candidateBuffer);
}

function findByUsername(username) {
  const lower = username.trim().toLowerCase();
  return users.find(u => u.username.toLowerCase() === lower) || null;
}

function findById(id) {
  return users.find(u => u.id === id) || null;
}

function register(username, password) {
  const cleanUsername = (username || '').trim();
  if (cleanUsername.length < 3) {
    throw new Error('Username must be at least 3 characters');
  }
  if (!password || password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  if (findByUsername(cleanUsername)) {
    throw new Error('That username is already taken');
  }

  const user = {
    id: nanoid(12),
    username: cleanUsername,
    passwordHash: hashPassword(password),
    createdAt: new Date().toISOString()
  };
  users.push(user);
  persist();
  return { id: user.id, username: user.username };
}

function verifyCredentials(username, password) {
  const user = findByUsername(username || '');
  if (!user) return null;
  if (!verifyPassword(password || '', user.passwordHash)) return null;
  return { id: user.id, username: user.username };
}

load();

module.exports = { register, verifyCredentials, findByUsername, findById };
