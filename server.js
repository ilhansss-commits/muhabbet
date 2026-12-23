// Sohbet sitesi sunucusu. Ek paket gerektirmez: "node server.js" yeterli.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA = path.join(__dirname, 'veri.json');
// İsteğe bağlı: TURN sunucusu gerekirse ICE_SERVERS değişkenine JSON olarak yazılır.
let ICE = [{ urls: 'stun:stun.l.google.com:19302' }];
try { if (process.env.ICE_SERVERS) ICE = JSON.parse(process.env.ICE_SERVERS); }
catch { console.log('ICE_SERVERS geçerli JSON değil, varsayılan kullanılıyor.'); }

let guilds = Object.create(null);
try { Object.assign(guilds, JSON.parse(fs.readFileSync(DATA, 'utf8'))); } catch {}
let saveTimer;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => fs.writeFile(DATA, JSON.stringify(guilds), () => {}), 500);
}

const clients = new Map(); // id -> {id, token, name, code, voice, muted, sharing, res, last}
const rid = (n) => crypto.randomBytes(n).toString('hex');
const clean = (s, n) => String(s ?? '').trim().slice(0, n);
const send = (c, event, data) => c.res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
const members = (code) => [...clients.values()].filter((c) => c.code === code);

function broadcastState(code) {
  const g = guilds[code];
  if (!g) return;
  const list = members(code);
  const data = {
    name: g.name,
    channels: g.channels,
    members: list.map(({ id, name, voice, muted, sharing }) => ({ id, name, voice, muted, sharing })),
  };
  list.forEach((c) => send(c, 'state', data));
}

function readBody(req, cb) {
  let body = '';
  req.on('data', (d) => { body += d; if (body.length > 100000) req.destroy(); });
  req.on('end', () => { try { cb(JSON.parse(body) || {}); } catch { cb(null); } });
}

const json = (res, status, obj) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
};

function handle(c, m) {
  const g = guilds[c.code];
  if (m.type === 'chat') {
    const text = clean(m.text, 1000);
    if (!text || Date.now() - c.last < 300) return;
    c.last = Date.now();
    const msg = { name: c.name, text, time: Date.now() };
    g.messages.push(msg);
    g.messages = g.messages.slice(-200);
    save();
    members(c.code).forEach((x) => send(x, 'chat', msg));
  } else if (m.type === 'voice') {
    c.voice = g.channels.includes(m.channel) ? m.channel : null;
    c.sharing = false;
    broadcastState(c.code);
  } else if (m.type === 'status') {
    c.muted = !!m.muted;
    c.sharing = !!m.sharing;
    broadcastState(c.code);
  } else if (m.type === 'channel') {
    const name = clean(m.name, 24);
    if (!name || g.channels.includes(name) || g.channels.length >= 20) return;
    g.channels.push(name);
    save();
    broadcastState(c.code);
  } else if (m.type === 'signal') {
    const to = clients.get(m.to);
    if (to && to.code === c.code) send(to, 'signal', { from: c.id, data: m.data });
  }
}

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');

  if (req.method === 'GET' && url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return fs.createReadStream(path.join(__dirname, 'index.html')).pipe(res);
  }

  if (req.method === 'POST' && url.pathname === '/api/create') {
    return readBody(req, (b) => {
      const name = clean(b && b.name, 40);
      if (!name) return json(res, 400, { error: 'Sunucu adı gerekli' });
      if (Object.keys(guilds).length >= 200) return json(res, 429, { error: 'Sunucu sınırına ulaşıldı' });
      const code = rid(6);
      guilds[code] = { name, channels: ['Sohbet Odası', 'Oyun Odası'], messages: [] };
      save();
      json(res, 200, { code });
    });
  }

  if (req.method === 'GET' && url.pathname === '/api/events') {
    const code = url.searchParams.get('code');
    const name = clean(url.searchParams.get('name'), 24);
    // Ücretsiz barındırmada kayıtlar silinebilir: davet linkindeki adla sunucuyu yeniden kur.
    const guildName = clean(url.searchParams.get('guild'), 40);
    if (!guilds[code] && guildName && /^[0-9a-f]{12}$/.test(code) && Object.keys(guilds).length < 200) {
      guilds[code] = { name: guildName, channels: ['Sohbet Odası', 'Oyun Odası'], messages: [] };
      save();
    }
    if (!guilds[code] || !name) return json(res, 404, { error: 'Sunucu bulunamadı' });
    if (members(code).length >= 50) return json(res, 429, { error: 'Sunucu dolu' });
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'X-Accel-Buffering': 'no',
    });
    const c = { id: rid(8), token: rid(16), name, code, voice: null, muted: false, sharing: false, res, last: 0 };
    clients.set(c.id, c);
    send(c, 'hello', { id: c.id, token: c.token, ice: ICE, messages: guilds[code].messages });
    broadcastState(code);
    const ping = setInterval(() => res.write(': ping\n\n'), 20000);
    req.on('close', () => { clearInterval(ping); clients.delete(c.id); broadcastState(code); });
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/send') {
    return readBody(req, (m) => {
      const c = m && clients.get(m.id);
      if (!c || c.token !== m.token) return json(res, 403, { error: 'Oturum yok' });
      handle(c, m);
      json(res, 200, { ok: true });
    });
  }

  res.writeHead(404);
  res.end();
}).listen(PORT, () => console.log(`Site hazır: http://localhost:${PORT}`));
