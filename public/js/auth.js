const SafeScanAuth = (() => {
  async function getSession() {
    const res = await fetch('/api/auth/me');
    if (!res.ok) return null;
    return res.json();
  }

  function injectUserNav(username) {
    const nav = document.querySelector('.top-nav');
    if (!nav) return;

    const span = document.createElement('span');
    span.className = 'nav-username';
    span.textContent = username;
    nav.appendChild(span);

    const logoutBtn = document.createElement('button');
    logoutBtn.type = 'button';
    logoutBtn.className = 'link-btn nav-logout';
    logoutBtn.textContent = 'Logout';
    logoutBtn.addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST' });
      window.location.href = 'login.html';
    });
    nav.appendChild(logoutBtn);
  }

  async function requireSession() {
    const session = await getSession();
    if (!session) {
      window.location.href = 'login.html';
      return null;
    }
    injectUserNav(session.username);
    return session;
  }

  function showError(message) {
    const box = document.getElementById('authError');
    box.textContent = message;
    box.hidden = false;
  }

  function clearError() {
    const box = document.getElementById('authError');
    box.hidden = true;
  }

  function initTabs() {
    const tabBtns = document.querySelectorAll('.tab-btn');
    tabBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        tabBtns.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        document.querySelectorAll('.tab-content').forEach(tc => tc.classList.remove('active'));
        document.querySelector(`[data-tab-content="${btn.dataset.tab}"]`).classList.add('active');
        clearError();
      });
    });
  }

  async function submitAuthForm(url, payload) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Request failed');
    return data;
  }

  function initLoginPage() {
    initTabs();

    document.getElementById('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearError();
      const username = document.getElementById('loginUsername').value.trim();
      const password = document.getElementById('loginPassword').value;
      try {
        await submitAuthForm('/api/auth/login', { username, password });
        window.location.href = 'index.html';
      } catch (err) {
        showError(err.message);
      }
    });

    document.getElementById('registerForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearError();
      const username = document.getElementById('registerUsername').value.trim();
      const password = document.getElementById('registerPassword').value;
      try {
        await submitAuthForm('/api/auth/register', { username, password });
        window.location.href = 'index.html';
      } catch (err) {
        showError(err.message);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (document.getElementById('loginForm')) {
      initLoginPage();
    }
  });

  return { requireSession };
})();
