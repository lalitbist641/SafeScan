function createClient(baseUrl) {
  let cookies = {};

  function cookieHeader() {
    return Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ');
  }

  function captureCookies(res) {
    const setCookie = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : []);
    for (const raw of setCookie) {
      const [pair] = raw.split(';');
      const idx = pair.indexOf('=');
      if (idx > -1) {
        cookies[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
      }
    }
  }

  async function request(method, urlPath, body) {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const cookieStr = cookieHeader();
    if (cookieStr) headers['Cookie'] = cookieStr;

    const res = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    captureCookies(res);
    return res;
  }

  return {
    get: (urlPath) => request('GET', urlPath),
    post: (urlPath, body) => request('POST', urlPath, body),
    delete: (urlPath) => request('DELETE', urlPath),
    async postForm(urlPath, formData) {
      const res = await fetch(`${baseUrl}${urlPath}`, {
        method: 'POST',
        headers: cookieHeader() ? { Cookie: cookieHeader() } : {},
        body: formData
      });
      captureCookies(res);
      return res;
    },
    clearCookies: () => { cookies = {}; }
  };
}

module.exports = { createClient };
