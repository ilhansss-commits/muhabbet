// Muhabbet sunucusu. Ek paket gerektirmez: "node server.js"
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const FILE = path.join(__dirname, 'veri.json');
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const MEDIA_LIMIT = 60 * 1024 * 1024; // toplam fotoğraf alanı
let ICE = [{ urls: 'stun:stun.l.google.com:19302' }];
try { if (process.env.ICE_SERVERS) ICE = JSON.parse(process.env.ICE_SERVERS); } catch { console.log('ICE_SERVERS geçersiz.'); }

let db = { users: {}, sessions: {}, guilds: {}, dms: {}, messages: {}, mediaIndex: [], posts: [], follows: {}, notifications: {}, savedMessages: {}, auditLogs: {} };
const audit = (g, actor, action, target = '', detail = '') => { if (!g) return; const list = (db.auditLogs[g.id] ||= []); list.push({ id: rid(8), actor, action: clean(action, 80), target: clean(target, 100), detail: clean(detail, 240), time: Date.now() }); if (list.length > 500) list.splice(0, list.length - 500); };
const media = new Map(); // id -> data URL

// ---------- Kayıt ----------
async function redis(...cmd) {
  const r = await fetch(REDIS_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + REDIS_TOKEN }, body: JSON.stringify(cmd) });
  const d = await r.json();
  if (d.error) throw new Error(d.error);
  return d.result;
}
async function load() {
  if (REDIS_URL) {
    // Okuma başarısızsa başlatma: boş veriyle eskisinin üstüne yazılmasın.
    const raw = await redis('GET', 'db');
    if (raw) db = JSON.parse(raw);
  } else {
    try {
      const d = JSON.parse(fs.readFileSync(FILE, 'utf8'));
      db = d.db;
      Object.entries(d.media).forEach(([k, v]) => media.set(k, v));
    } catch (e) { if (e.code !== 'ENOENT') throw e; }
  }
}
let saveTimer = null, saving = Promise.resolve();
function write() {
  saveTimer = null;
  // Dosya tabanlı kayıtta atomik yazım: Render/Node kapanırken yarım veri.json
  // oluşma riskini azaltır. Önce aynı klasörde geçici dosyaya yazıp sonra rename eder.
  saving = saving.then(async () => {
    if (REDIS_URL) {
      await redis('SET', 'db', JSON.stringify(db));
      return;
    }
    const payload = JSON.stringify({ db, media: Object.fromEntries(media) });
    const tmp = FILE + '.tmp';
    await fs.promises.writeFile(tmp, payload, { mode: 0o600 });
    await fs.promises.rename(tmp, FILE);
  }).catch((e) => console.log('Kayıt hatası:', e.message));
  return saving;
}
function save() { saveTimer ||= setTimeout(write, 2000); }
for (const signalName of ['SIGTERM', 'SIGINT']) {
  process.on(signalName, () => {
    clearTimeout(saveTimer);
    write().then(() => process.exit(0));
  });
}

async function addMedia(dataUrl, max) {
  if (typeof dataUrl !== 'string' || dataUrl.length > max || !/^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/]+=*$/.test(dataUrl)) fail('Fotoğraf çok büyük ya da desteklenmiyor');
  return storeMedia(dataUrl);
}
async function storeMedia(dataUrl) {
  const id = rid(16);
  if (REDIS_URL) await redis('SET', 'm:' + id, dataUrl);
  media.set(id, dataUrl);
  db.mediaIndex.push([id, dataUrl.length]);
  let total = db.mediaIndex.reduce((n, x) => n + x[1], 0);
  while (total > MEDIA_LIMIT) {
    const [old, size] = db.mediaIndex.shift();
    total -= size;
    media.delete(old);
    if (REDIS_URL) redis('DEL', 'm:' + old).catch(() => {});
  }
  save();
  return id;
}

// ---------- Yardımcılar ----------
const rid = (n = 8) => crypto.randomBytes(n).toString('hex');
const clean = (s, n) => String(s ?? '').trim().slice(0, n);
const has = (o, k) => typeof k === 'string' && Object.hasOwn(o, k);
function fail(message) { throw Object.assign(new Error(message), { user: true }); }
const scrypt = (pw, salt) => new Promise((ok, no) => crypto.scrypt(pw, salt, 32, (e, k) => (e ? no(e) : ok(k.toString('hex')))));
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const b32 = (buf) => { const chars='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits=0,value=0,out=''; for(const byte of buf){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=chars[(value>>>(bits-5))&31];bits-=5;}} if(bits)out+=chars[(value<<(5-bits))&31]; return out; };
const unb32 = (str) => { const chars='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits=0,value=0,out=[]; for(const c of String(str).replace(/=+$/,'').toUpperCase()){const n=chars.indexOf(c);if(n<0)throw new Error('Invalid base32');value=(value<<5)|n;bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8;}} return Buffer.from(out); };
function totp(secret, at=Date.now()) { const counter=Math.floor(at/30000), msg=Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter)); const h=crypto.createHmac('sha1',unb32(secret)).update(msg).digest(); const o=h[h.length-1]&15; const n=(h.readUInt32BE(o)&0x7fffffff)%1000000; return String(n).padStart(6,'0'); }
function verifyTotp(secret, code) { if(!/^\d{6}$/.test(String(code||'')))return false; return [-1,0,1].some(w=>totp(secret,Date.now()+w*30000)===String(code)); }


const hits = new Map();
function limit(key, count, ms) {
  const now = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < ms);
  if (list.length >= count) fail('Çok hızlısın, biraz bekle');
  list.push(now);
  hits.set(key, list);
}
setInterval(() => hits.clear(), 3600000).unref();

// ---------- Bağlantılar ----------
const boards = new Map(); // kanal -> çizgiler (yeniden başlayınca silinir)
const conns = new Map(); // conn -> {id, user, res, voice, muted, deaf, cam, screen}
const tickets = new Map(); // tek kullanımlık bağlantı bileti -> kullanıcı
const send = (c, event, data) => c.res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
const connsOf = (user) => [...conns.values()].filter((c) => c.user === user);
const toUsers = (users, event, data) => conns.forEach((c) => users.includes(c.user) && send(c, event, data));

const publicUser = (id) => {
  const u = db.users[id];
  if (!u) return null;
  const online = connsOf(id).length > 0;
  return { id, username: u.username, name: u.name, avatar: u.avatar, about: u.about, cover: u.cover || null, pronouns: u.pronouns || '', website: u.website || '', theme: u.profileTheme || 'default', badges: u.badges || [], privateAccount: !!u.privateAccount, twoFactorEnabled: !!u.totpSecret, admin: !!(process.env.ADMIN_USERNAME && u.username === process.env.ADMIN_USERNAME.toLowerCase()), status: online && u.status !== 'invisible' ? u.status : 'offline' };
};

const PERMS = ['channels', 'messages', 'kick', 'manage', 'voice', 'mention'];
const can = (g, user, perm) => g.owner === user || (g.memberRoles[user] || []).some((id) => g.roles.find((r) => r.id === id)?.perms.includes(perm));
const canSee = (g, user, ch) => !ch.roles.length || can(g, user, 'channels') || ch.roles.some((r) => (g.memberRoles[user] || []).includes(r));
function member(user, id, perm) {
  if (!has(db.guilds, id) || !db.guilds[id].members.includes(user)) fail('Sunucu bulunamadı');
  if (perm && !can(db.guilds[id], user, perm)) fail('Bunun için yetkin yok');
  return db.guilds[id];
}
// Yetkisi kalmayanları ses kanalından çıkar.
function checkVoice() {
  leaveVoiceWhere((c) => { const i = channelInfo(c.voice); return !i || !i.users.includes(c.user); });
}

// Bir kanal kimliğinden, kimlerin erişebildiğini bulur.
function channelInfo(cid) {
  if (has(db.dms, cid)) return { users: db.dms[cid], dm: true, type: 'dm' };
  for (const g of Object.values(db.guilds)) {
    const ch = g.channels.find((c) => c.id === cid);
    if (ch) return { guild: g, users: g.members.filter((u) => canSee(g, u, ch)), type: ch.type, channel: ch };
  }
  return null;
}
function access(user, cid) {
  const info = channelInfo(cid);
  if (!info || !info.users.includes(user)) fail('Bu kanala erişimin yok');
  return info;
}

function snapshot(user) {
  const guilds = Object.values(db.guilds).filter((g) => g.members.includes(user));
  const dms = Object.entries(db.dms).filter(([, u]) => u.includes(user)).map(([id, users]) => ({ id, users }));
  const me = db.users[user];
  const ids = new Set([user, ...guilds.flatMap((g) => g.members), ...dms.flatMap((d) => d.users)]);
  for (const g of guilds) for (const ch of g.channels.filter((c) => canSee(g, user, c))) for (const m of db.messages[ch.id] || []) ids.add(m.user);
  const visible = new Set([...guilds.flatMap((g) => g.channels.filter((c) => canSee(g, user, c)).map((c) => c.id)), ...dms.map((d) => d.id)]);
  const last = {};
  for (const cid of visible) last[cid] = db.messages[cid]?.at(-1)?.time || 0;
  return {
    me: { ...publicUser(user), status: me.status },
    users: Object.fromEntries([...ids].filter((i) => has(db.users, i)).map((i) => [i, publicUser(i)])),
    guilds: guilds.map((g) => ({
      id: g.id, name: g.name, icon: g.icon, banner: g.banner || null, owner: g.owner, members: g.members, invite: g.invite,
      channels: g.channels.filter((c) => canSee(g, user, c)), categories: g.categories || [], description: g.description || '',
      roles: g.roles, memberRoles: g.memberRoles, commands: g.commands, xp: g.xp, timeouts: g.timeouts, emojis: g.emojis || [],
      perms: PERMS.filter((p) => can(g, user, p)),
      bans: can(g, user, 'kick') ? g.bans : [],
      bots: can(g, user, 'manage') ? g.bots : [],
    })),
    dms,
    last,
    voice: [...conns.values()].filter((c) => c.voice && visible.has(c.voice)).sort((a, b) => { if (a.voice !== b.voice) return 0; const g = guilds.find(x => x.channels.some(ch => ch.id === a.voice)); const order = g?.voiceOrder?.[a.voice] || []; return (order.indexOf(a.user) < 0 ? 9999 : order.indexOf(a.user)) - (order.indexOf(b.user) < 0 ? 9999 : order.indexOf(b.user)); }).map((c) => ({ conn: c.id, user: c.user, channel: c.voice, muted: c.muted, deaf: c.deaf, cam: c.cam, screen: c.screen })),
  };
}
// Art arda değişiklikler tek güncellemede birleştirilir.
let syncTimer = null;
function sync() {
  syncTimer ||= setTimeout(() => {
    syncTimer = null;
    conns.forEach((c) => send(c, 'sync', snapshot(c.user)));
  }, 50);
}

function ownGuild(user, id) {
  if (!has(db.guilds, id) || !db.guilds[id].members.includes(user)) fail('Sunucu bulunamadı');
  if (db.guilds[id].owner !== user) fail('Bunu sadece sunucu sahibi yapabilir');
  return db.guilds[id];
}
function leaveVoiceWhere(test) {
  conns.forEach((c) => { if (c.voice && test(c)) { c.voice = c.cam = c.screen = null; send(c, 'voiceKick', {}); } });
}
const newChannel = (name, type, categoryId = '') => ({ id: rid(), name, type, categoryId: categoryId || '', roles: [], pins: [], locked: type === 'rules' || type === 'announcement' });

// ---------- Mesaj ve bot ----------
const BOT = 'Muhabbet Bot';
function post(cid, info, msg) {
  const list = (db.messages[cid] ||= []);
  const full = { id: rid(), user: null, text: '', image: null, file: null, poll: null, time: Date.now(), reply: null, reactions: {}, ...msg };
  list.push(full);
  if (list.length > 300) list.splice(0, list.length - 300);
  save();
  toUsers(info.users, 'message', { channel: cid, message: full });
  return full;
}
const say = (cid, info, text, bot = BOT) => post(cid, info, { bot, text });
const pick = (list) => list[crypto.randomInt(list.length)];
const HELP = [
  '/zar [en büyük sayı]', '/yazitura', '/sec pizza, döner, mantı', '/anket Soru | Seçenek 1 | Seçenek 2',
  '/tas-kagit-makas [taş|kağıt|makas]', '/bilmece', '/kelime', '/hatirlat 10 çayı al (dakika)', '/seviye', '/siralama', '/8top sorun', '/yardim',
].join('\n');

// Komut ise botun yapacağı işi döndürür.
function command(user, cid, info, text) {
  const [cmd, ...words] = text.split(/\s+/), arg = words.join(' ').trim(), name = db.users[user].name;
  const g = info.guild;
  const custom = g?.commands.find((c) => c.name === cmd.toLowerCase());
  if (custom) return () => say(cid, info, custom.reply);
  switch (cmd.toLocaleLowerCase('tr-TR').replace(/ı/g, 'i')) {
    case '/yardim': return () => say(cid, info, 'Komutlar:\n' + HELP + (g?.commands.length ? '\n' + g.commands.map((c) => c.name).join('\n') : ''));
    case '/zar': { const max = Math.min(Math.max(parseInt(arg, 10) || 6, 2), 1000000); return () => say(cid, info, `🎲 ${name}: ${1 + crypto.randomInt(max)} (1-${max})`); }
    case '/yazitura': return () => say(cid, info, `🪙 ${name}: ${pick(['Yazı', 'Tura'])}`);
    case '/sec': { const list = arg.split(',').map((x) => x.trim()).filter(Boolean); if (list.length < 2) fail('Örnek: /sec pizza, döner'); return () => say(cid, info, `🤔 Bence: ${pick(list)}`); }
    case '/8top': return () => say(cid, info, `🎱 ${pick(['Kesinlikle evet', 'Büyük ihtimalle', 'Belki', 'Sonra tekrar sor', 'Pek sanmam', 'Asla'])}`);
    case '/tas-kagit-makas': { const choice=arg.toLocaleLowerCase('tr-TR'); if(!['taş','tas','kağıt','kagit','makas'].includes(choice)) fail('Örnek: /tas-kagit-makas taş'); const c=choice==='tas'?'taş':choice==='kagit'?'kağıt':choice, bot=pick(['taş','kağıt','makas']); const result=c===bot?'Berabere':(c==='taş'&&bot==='makas'||c==='kağıt'&&bot==='taş'||c==='makas'&&bot==='kağıt')?'Kazandın!':'Bot kazandı'; return () => say(cid,info,`🎮 ${name}: ${c} · Muhabbet: ${bot} → ${result}`); }
    case '/bilmece': { const r=pick([{q:'Dışı var içi yok, tekme yer suçu yok.',a:'top'},{q:'Ben giderim o gider, arkamdan tin tin eder.',a:'gölge'},{q:'Kat kat ama pasta değil, açılır ama kapı değil.',a:'kitap'}]); return () => say(cid,info,`🧩 Bilmece: ${r.q}\nCevap için tahminini yaz! (Cevap: ${r.a})`); }
    case '/kelime': return () => say(cid,info,`🔤 Kelime oyunu: ${pick(['K _ T _ P','A _ A _ A','B _ L _ K','D _ N _ Z'])} — eksik harfleri tamamla!`);
    case '/anket': {
      const [question, ...options] = arg.split('|').map((x) => x.trim()).filter(Boolean);
      if (options.length < 2 || options.length > 6) fail('Örnek: /anket Ne oynayalım? | Okey | Tavla');
      return () => post(cid, info, { user, poll: { question: question.slice(0, 200), options: options.map((o) => ({ text: o.slice(0, 80), votes: [] })) } });
    }
    case '/hatirlat': {
      const minutes = Number(words[0]), note = words.slice(1).join(' ');
      if (!(minutes > 0 && minutes <= 10080) || !note) fail('Örnek: /hatirlat 10 çayı al');
      if (db.reminders.filter((r) => r.user === user).length >= 10) fail('En fazla 10 hatırlatıcı kurabilirsin');
      return () => { db.reminders.push({ user, channel: cid, note, at: Date.now() + minutes * 60000 }); say(cid, info, `⏰ Tamam ${name}, ${minutes} dakika sonra hatırlatacağım.`); };
    }
    case '/seviye': { if (!g) fail('Bu komut sunucuda çalışır'); const xp = g.xp[user] || 0; return () => say(cid, info, `⭐ ${name}: seviye ${level(xp)}, ${xp} puan`); }
    case '/siralama': {
      if (!g) fail('Bu komut sunucuda çalışır');
      const top = Object.entries(g.xp).filter(([u]) => has(db.users, u) && g.members.includes(u)).sort((a, b) => b[1] - a[1]).slice(0, 10);
      return () => say(cid, info, '🏆 Sıralama\n' + top.map(([u, xp], i) => `${i + 1}. ${db.users[u].name} — seviye ${level(xp)} (${xp})`).join('\n'));
    }
    default: return null;
  }
}
const level = (xp) => Math.floor(Math.sqrt(xp / 50));
const lastXp = new Map();
function addXp(g, user, cid, info) {
  if (Date.now() - (lastXp.get(g.id + user) || 0) < 30000) return;
  lastXp.set(g.id + user, Date.now());
  const before = level(g.xp[user] || 0);
  g.xp[user] = (g.xp[user] || 0) + 10;
  if (level(g.xp[user]) > before) say(cid, info, `🎉 ${db.users[user].name} seviye ${level(g.xp[user])} oldu!`);
}
setInterval(() => {
  const due = (db.reminders || []).filter((r) => r.at <= Date.now());
  if (!due.length) return;
  db.reminders = db.reminders.filter((r) => !due.includes(r));
  for (const r of due) {
    const info = channelInfo(r.channel);
    if (info?.users.includes(r.user)) say(r.channel, info, `⏰ @${db.users[r.user].username} hatırlatma: ${r.note}`);
  }
  save();
}, 10000).unref();

// ---------- Dosya yükleme ----------
const FILE_LIMIT = 5 * 1024 * 1024;
const uploads = new Map(); // yüklenmiş ama henüz mesaja eklenmemiş dosyalar
const recoveryCode = () => rid(8).match(/.{4}/g).join('-');

// ---------- İşlemler ----------
const ops = {
  async register(_, b, ip) {
    limit('reg' + ip, 10, 3600000);
    const username = clean(b.username, 20).toLowerCase();
    if (!/^[a-z0-9_.]{3,20}$/.test(username)) fail('Kullanıcı adı 3-20 karakter olmalı: İngilizce harf, rakam, nokta, alt çizgi');
    const pw = String(b.password || '');
    if (pw.length < 6 || pw.length > 100) fail('Şifre en az 6 karakter olmalı');
    const salt = rid(16), hash = await scrypt(pw, salt);
    if (Object.values(db.users).some((u) => u.username === username)) fail('Bu kullanıcı adı alınmış');
    if (Object.keys(db.users).length >= 1000) fail('Kayıt sınırı doldu');
    const id = rid();
    const recovery = recoveryCode();
    db.users[id] = { username, name: clean(b.name, 32) || username, salt, hash, avatar: null, about: '', status: 'online', recovery: sha(recovery) };
    return { ...newSession(id), recovery };
  },
  async login(_, b, ip) {
    limit('log' + ip, 20, 600000);
    const username = clean(b.username, 20).toLowerCase();
    const found = Object.entries(db.users).find(([, u]) => u.username === username);
    const hash = await scrypt(String(b.password || '').slice(0, 100), found ? found[1].salt : 'x');
    if (!found || found[1].hash !== hash) fail('Kullanıcı adı ya da şifre yanlış');
    if (found[1].totpSecret && !b.totp) return { needsTotp:true };
    if (found[1].totpSecret && !verifyTotp(found[1].totpSecret,b.totp)) fail('Doğrulama kodu hatalı');
    return newSession(found[0]);
  },
  async reset(_, b, ip) {
    limit('reset' + ip, 8, 3600000);
    const username = clean(b.username, 20).toLowerCase(), pw = String(b.password || '');
    if (pw.length < 6 || pw.length > 100) fail('Yeni şifre en az 6 karakter olmalı');
    const found = Object.entries(db.users).find(([, u]) => u.username === username);
    if (!found || !found[1].recovery || found[1].recovery !== sha(clean(b.code, 40).toLowerCase())) fail('Kullanıcı adı ya da kurtarma kodu yanlış');
    const [id, u] = found, recovery = recoveryCode();
    u.hash = await scrypt(pw, u.salt);
    u.recovery = sha(recovery);
    for (const [k, v] of Object.entries(db.sessions)) if (v === id) delete db.sessions[k];
    connsOf(id).forEach((c) => c.res.end());
    return { ...newSession(id), recovery };
  },
  async newRecovery(user, b) {
    limit('rec' + user, 5, 600000);
    const u = db.users[user];
    if (await scrypt(String(b.password || ''), u.salt) !== u.hash) fail('Şifre yanlış');
    const recovery = recoveryCode();
    u.recovery = sha(recovery);
    save();
    return { recovery };
  },
  logout(user, b) { delete db.sessions[sha(b.token)]; save(); connsOf(user).forEach((c) => c.res.end()); },
  ticket(user) { const t = rid(16); tickets.set(t, user); setTimeout(() => tickets.delete(t), 30000).unref(); return { ticket: t }; },

  feedList(user, b) {
    const blocked = new Set(db.blocks?.[user] || []);
    const mode = b.mode === 'following' ? 'following' : 'explore';
    const followed = db.follows[user] || [];
    const eligible = (db.posts || []).filter(p => has(db.users, p.user) && !blocked.has(p.user) && !(db.blocks?.[p.user] || []).includes(user) && (!db.users[p.user].privateAccount || p.user === user || followed.includes(p.user)) && (mode === 'explore' || p.user === user || followed.includes(p.user)));
    const posts = (mode === 'explore' ? eligible.sort((a,b) => ((b.likes?.length||0)*2+(b.comments?.length||0)*3+(b.time||0)/86400000)-((a.likes?.length||0)*2+(a.comments?.length||0)*3+(a.time||0)/86400000)) : eligible.sort((a,b)=>(b.time||0)-(a.time||0)))
      .slice(0,120).map(p => ({ ...p, author: publicUser(p.user), liked: p.likes.includes(user), comments: p.comments.slice(-30).map(c => ({ ...c, author: publicUser(c.user) })) }));
    return { posts, following: followed, followers: Object.entries(db.follows).filter(([, ids]) => ids.includes(user)).map(([id]) => id) };
  },
  async feedPost(user, b) {
    limit('post' + user, 12, 60000);
    const text = clean(b.text, 1200);
    if (!text && !b.image) fail('Bir şeyler yaz ya da fotoğraf ekle');
    if ((db.posts || []).filter(p => p.user === user).length >= 500) fail('Gönderi sınırına ulaştın');
    const image = b.image ? await addMedia(b.image, 900000) : null;
    const post = { id: rid(12), user, text, image, time: Date.now(), likes: [], comments: [] };
    (db.posts ||= []).push(post);
    const badges = (db.users[user].badges ||= []); if (!badges.includes('İlk paylaşım')) badges.push('İlk paylaşım');
    if (db.posts.length > 3000) db.posts.splice(0, db.posts.length - 3000);
    save();
    return { ok: true, id: post.id };
  },
  feedLike(user, b) {
    const p = (db.posts || []).find(x => x.id === b.id);
    if (!p) fail('Gönderi bulunamadı');
    if ((db.blocks?.[user] || []).includes(p.user) || (db.blocks?.[p.user] || []).includes(user) || (db.users[p.user]?.privateAccount && p.user!==user && !(db.follows[user]||[]).includes(p.user))) fail('Bu gönderiye erişimin yok');
    p.likes ||= [];
    const i = p.likes.indexOf(user);
    if (i >= 0) p.likes.splice(i, 1); else {
      p.likes.push(user);
      if (p.user !== user) { (db.notifications[p.user] ||= []).unshift({ id: rid(), type: 'like', from: user, post: p.id, time: Date.now(), seen: false }); }
    }
    save(); return { likes: p.likes.length, liked: p.likes.includes(user) };
  },
  feedComment(user, b) {
    const p = (db.posts || []).find(x => x.id === b.id);
    const text = clean(b.text, 500);
    if (!p || !text) fail('Yorum boş olamaz');
    if ((db.blocks?.[user] || []).includes(p.user) || (db.blocks?.[p.user] || []).includes(user) || (db.users[p.user]?.privateAccount && p.user!==user && !(db.follows[user]||[]).includes(p.user))) fail('Bu gönderiye erişimin yok');
    p.comments ||= [];
    if (p.comments.length >= 500) fail('Yorum sınırına ulaşıldı');
    const comment = { id: rid(), user, text, time: Date.now() };
    p.comments.push(comment);
    if (p.user !== user) { (db.notifications[p.user] ||= []).unshift({ id: rid(), type: 'comment', from: user, post: p.id, time: Date.now(), seen: false }); }
    save(); return { ...comment, author: publicUser(user) };
  },
  feedDelete(user, b) {
    const i = (db.posts || []).findIndex(p => p.id === b.id && p.user === user);
    if (i < 0) fail('Gönderi bulunamadı veya sana ait değil');
    db.posts.splice(i, 1); save(); return { ok: true };
  },
  followToggle(user, b) {
    if (!has(db.users, b.user) || b.user === user) fail('Bu kullanıcı takip edilemez');
    if ((db.blocks?.[user] || []).includes(b.user) || (db.blocks?.[b.user] || []).includes(user)) fail('Engellenen kullanıcı takip edilemez');
    const list = (db.follows[user] ||= []), i = list.indexOf(b.user);
    if (i >= 0) list.splice(i, 1); else {
      if (list.length >= 2000) fail('Takip sınırına ulaştın');
      if (db.users[b.user].privateAccount) { db.followRequests ||= {}; const req=db.followRequests[b.user] ||= []; if(!req.includes(user))req.push(user); (db.notifications[b.user] ||= []).unshift({ id: rid(), type: 'follow_request', from: user, time: Date.now(), seen: false }); save(); return { following:false, pending:true }; }
      list.push(b.user);
      (db.notifications[b.user] ||= []).unshift({ id: rid(), type: 'follow', from: user, time: Date.now(), seen: false });
    }
    save(); return { following: list.includes(b.user), pending:false };
  },
  feedNotifications(user) {
    const list = (db.notifications[user] || []).slice(0, 60).map(n => ({ ...n, author: publicUser(n.from) }));
    (db.notifications[user] || []).forEach(n => n.seen = true); save();
    return { notifications: list };
  },
  followRequests(user) { return { users:(db.followRequests?.[user]||[]).map(id=>publicUser(id)).filter(Boolean) }; },
  socialGraph(user) {
    const following = db.follows[user] || [];
    const followers = Object.entries(db.follows).filter(([, ids]) => ids.includes(user)).map(([id]) => id);
    const friends = following.filter(id => followers.includes(id)).map(publicUser).filter(Boolean);
    const incoming = (db.followRequests?.[user] || []).map(publicUser).filter(Boolean);
    const outgoing = Object.entries(db.followRequests || {}).filter(([, ids]) => ids.includes(user)).map(([id]) => publicUser(id)).filter(Boolean);
    return { friends, incoming, outgoing };
  },
  followRequestCancel(user, b) {
    const list = db.followRequests?.[b.user] || []; const i = list.indexOf(user);
    if (i < 0) fail('Bekleyen istek bulunamadı'); list.splice(i, 1); save(); return { ok: true };
  },
  followRequestRespond(user,b) {
    const requests=db.followRequests ||= {}; const list=requests[user] ||= []; const i=list.indexOf(b.user);
    if(i<0) fail('Takip isteği bulunamadı'); list.splice(i,1);
    if(b.accept){ const followers=db.follows[b.user] ||= []; if(!followers.includes(user))followers.push(user); (db.notifications[b.user] ||= []).unshift({id:rid(),type:'follow_accepted',from:user,time:Date.now(),seen:false}); }
    save(); return {ok:true};
  },
  storyCreate: async (user, b) => {
    limit('story' + user, 10, 3600000);
    let image=null, video=null;
    if (b.file) { const up=uploads.get(b.file); if(!up || up.user!==user || !/^(image\/(jpeg|png|webp|gif)|video\/(mp4|webm|ogg))$/.test(up.type)) fail('Hikâye için desteklenen bir fotoğraf veya video seçmelisin'); if(up.size>5*1024*1024) fail('Hikâye en fazla 5 MB olabilir'); if(up.type.startsWith('image/'))image=b.file; else video=b.file; uploads.delete(b.file); }
    else if (b.image) image = await addMedia(b.image, 1200000);
    else fail('Hikâye için fotoğraf veya video seçmelisin');
    const story = { id: rid(12), user, image, video, mediaType:video?'video': 'image', text: clean(b.text, 180), time: Date.now(), expires: Date.now() + 86400000, viewers: [] };
    (db.stories ||= []).push(story); save(); return { ok: true, id: story.id };
  },
  storyList(user) {
    db.stories ||= [];
    db.stories = db.stories.filter(x => x.expires > Date.now());
    const hidden = new Set(db.blocks?.[user] || []);
    const stories = db.stories.filter(x => !hidden.has(x.user) && !(db.blocks?.[x.user] || []).includes(user) && (!db.users[x.user]?.privateAccount || x.user===user || (db.follows[user]||[]).includes(x.user)))
      .map(x => ({ ...x, author: publicUser(x.user), viewed: x.viewers.includes(user), viewers: x.user === user ? x.viewers.map(publicUser).filter(Boolean) : undefined }));
    return { stories };
  },
  storyView(user, b) {
    const s = (db.stories || []).find(x => x.id === b.id && x.expires > Date.now());
    if (!s) fail('Hikâye bulunamadı');
    if ((db.blocks?.[user] || []).includes(s.user) || (db.blocks?.[s.user] || []).includes(user) || (db.users[s.user]?.privateAccount && s.user!==user && !(db.follows[user]||[]).includes(s.user))) fail('Bu hikâyeye erişimin yok');
    if (s.user !== user && !(s.viewers || []).includes(user)) { s.viewers.push(user); (db.notifications[s.user] ||= []).unshift({id:rid(),type:'story_view',from:user,story:s.id,time:Date.now(),seen:false}); }
    save(); return { ok: true };
  },
  storyDelete(user, b) {
    const i = (db.stories || []).findIndex(x => x.id === b.id && x.user === user);
    if (i < 0) fail('Hikâye bulunamadı'); db.stories.splice(i, 1); save(); return { ok: true };
  },
  blockToggle(user, b) {
    if (!has(db.users, b.user) || b.user === user) fail('Bu kullanıcı engellenemez');
    const list = (db.blocks[user] ||= []), i = list.indexOf(b.user);
    if (i >= 0) list.splice(i, 1); else { if (list.length >= 2000) fail('Engelleme sınırına ulaştın'); list.push(b.user); }
    if (i < 0) { const a=db.follows[user] ||= []; const j=a.indexOf(b.user); if(j>=0)a.splice(j,1); const z=db.follows[b.user] ||= []; const k=z.indexOf(user); if(k>=0)z.splice(k,1); }
    save(); return { blocked: list.includes(b.user) };
  },
  blockList(user) { return { users: (db.blocks[user] || []).map(id => publicUser(id)).filter(Boolean) }; },
  reportCreate(user, b) {
    const target = clean(b.target, 80), reason = clean(b.reason, 500), type = ['user','post','message','guild'].includes(b.type) ? b.type : 'user';
    if (!target || !reason) fail('Şikâyet nedeni ve hedef gerekli');
    if (type === 'user' && !has(db.users,target)) fail('Şikâyet edilecek kullanıcı bulunamadı');
    if (type === 'post' && !(db.posts||[]).some(p=>p.id===target)) fail('Şikâyet edilecek gönderi bulunamadı');
    (db.reports ||= []).push({ id: rid(12), user, target, type, reason, time: Date.now(), status: 'open' });
    if (db.reports.length > 10000) db.reports.shift(); save(); return { ok: true };
  },
  reportList(user) {
    if (!process.env.ADMIN_USERNAME || db.users[user]?.username !== process.env.ADMIN_USERNAME.toLowerCase()) fail('Şikâyetleri yalnızca platform yöneticisi görüntüleyebilir');
    return { reports: (db.reports || []).filter(r => r.status === 'open').slice(-100).reverse() };
  },
  reportResolve(user, b) {
    if (!process.env.ADMIN_USERNAME || db.users[user]?.username !== process.env.ADMIN_USERNAME.toLowerCase()) fail('Şikâyetleri yalnızca platform yöneticisi yönetebilir');
    const r = (db.reports || []).find(x => x.id === b.id); if (r) r.status='resolved'; save(); return { ok:true };
  },
  async guildEmojiAdd(user,b) {
    const g = member(user,b.guild,'manage'); const name=clean(b.name,24).toLowerCase();
    if (!/^[a-z0-9_]{2,24}$/.test(name)) fail('Emoji adı 2-24 karakter olmalı');
    if (!b.image) fail('Emoji görseli gerekli'); g.emojis ||= [];
    if (g.emojis.length>=50 || g.emojis.some(x=>x.name===name)) fail('Emoji sınırı dolu veya isim kullanılıyor');
    const image=await addMedia(b.image,180000); const item={id:rid(8),name,image,by:user}; g.emojis.push(item); save(); sync(); return item;
  },
  guildEmojiDelete(user,b) {
    const g=member(user,b.guild,'manage'); g.emojis ||= []; g.emojis=g.emojis.filter(x=>x.id!==b.id); save(); sync(); return {ok:true};
  },
  totpSetup(user) {
    if(db.users[user].totpSecret) fail('İki aşamalı doğrulama zaten etkin');
    const secret=b32(crypto.randomBytes(20)); db.users[user].totpPending=secret; save();
    const issuer='Muhabbet', account=db.users[user].username;
    return {secret,otpauth:`otpauth://totp/${encodeURIComponent(issuer+':'+account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`};
  },
  totpEnable(user,b) {
    const u=db.users[user]; if(u.totpSecret) fail('İki aşamalı doğrulama zaten etkin'); if(!u.totpPending || !verifyTotp(u.totpPending,b.code)) fail('Doğrulama kodu hatalı');
    u.totpSecret=u.totpPending; delete u.totpPending; save(); sync(); return {enabled:true};
  },
  totpDisable(user,b) {
    const u=db.users[user]; if(!u.totpSecret || !verifyTotp(u.totpSecret,b.code)) fail('Doğrulama kodu hatalı');
    delete u.totpSecret; delete u.totpPending; save(); sync(); return {enabled:false};
  },
  profileView(user,b) {
    const target=b.user; if(!has(db.users,target)) fail('Kullanıcı bulunamadı');
    if((db.blocks?.[user]||[]).includes(target)||(db.blocks?.[target]||[]).includes(user)) fail('Bu profile erişimin yok');
    const u=db.users[target], allowed=target===user || !u.privateAccount || (db.follows[user]||[]).includes(target);
    const posts=allowed?(db.posts||[]).filter(p=>p.user===target).slice(-20).reverse().map(p=>({...p,liked:p.likes.includes(user)})):[];
    return {profile:publicUser(target),posts,postsCount:(db.posts||[]).filter(p=>p.user===target).length,followers:Object.entries(db.follows).filter(([,ids])=>ids.includes(target)).length,following:(db.follows[target]||[]).length,locked:!allowed};
  },
  async profile(user, b) {
    const u = db.users[user];
    if (b.avatar) u.avatar = await addMedia(b.avatar, 200000);
    if (b.name !== undefined) u.name = clean(b.name, 32) || u.username;
    if (b.about !== undefined) u.about = clean(b.about, 190);
    if (b.pronouns !== undefined) u.pronouns = clean(b.pronouns, 32);
    if (b.website !== undefined) { const w=clean(b.website,120); if (w && !/^https?:\/\//i.test(w)) fail('Web sitesi http:// veya https:// ile başlamalı'); u.website=w; }
    if (b.cover) u.cover = await addMedia(b.cover, 900000);
    if (b.profileTheme !== undefined && ['default','violet','blue','emerald','rose'].includes(b.profileTheme)) u.profileTheme=b.profileTheme;
    if (b.privateAccount !== undefined) u.privateAccount=!!b.privateAccount;
    if (['online', 'idle', 'dnd', 'invisible'].includes(b.status)) u.status = b.status;
    save(); sync();
  },
  async password(user, b) {
    limit('pw' + user, 5, 600000);
    const u = db.users[user], pw = String(b.password || '');
    if (await scrypt(String(b.old || ''), u.salt) !== u.hash) fail('Eski şifre yanlış');
    if (pw.length < 6 || pw.length > 100) fail('Yeni şifre en az 6 karakter olmalı');
    u.hash = await scrypt(pw, u.salt);
    for (const [k, v] of Object.entries(db.sessions)) if (v === user && k !== sha(b.token)) delete db.sessions[k];
    save();
  },

  guildCreate(user, b) {
    const name = clean(b.name, 40);
    if (!name) fail('Sunucu adı gerekli');
    if (Object.values(db.guilds).filter((g) => g.owner === user).length >= 20) fail('En fazla 20 sunucu kurabilirsin');
    const id = rid();
    const textCategory = rid(), voiceCategory = rid();
    db.users[user].badges ||= []; if (!db.users[user].badges.includes('Topluluk kurucusu')) db.users[user].badges.push('Topluluk kurucusu');
    db.guilds[id] = { id, name, description: '', icon: null, owner: user, members: [user], bans: [], invite: rid(5), categories: [{id:textCategory,name:'METİN KANALLARI',type:'text'},{id:voiceCategory,name:'SES KANALLARI',type:'voice'}], roles: [], memberRoles: {}, voiceOrder: {}, bots: [], commands: [], xp: {}, timeouts: {}, channels: [newChannel('genel', 'text', textCategory), newChannel('medya', 'text', textCategory), newChannel('Sohbet Odası', 'voice', voiceCategory), newChannel('Oyun Odası', 'voice', voiceCategory)] };
    save(); sync();
    return { guild: id };
  },
  guildJoin(user, b) {
    limit('join' + user, 20, 600000);
    const code = clean(b.invite, 200).split('davet=').pop();
    const g = Object.values(db.guilds).find((x) => x.invite === code);
    if (!g) fail('Davet kodu geçersiz');
    if (g.bans.includes(user)) fail('Bu sunucudan yasaklandın');
    if (!g.members.includes(user)) {
      if (g.members.length >= 100) fail('Sunucu dolu');
      g.members.push(user);
    }
    save(); sync();
    return { guild: g.id };
  },
  async guildEdit(user, b) {
    const g = member(user, b.guild, 'manage');
    if (b.icon) g.icon = await addMedia(b.icon, 200000);
    if (b.banner) g.banner = await addMedia(b.banner, 900000);
    if (clean(b.name, 40)) g.name = clean(b.name, 40);
    if (b.description !== undefined) g.description = clean(b.description, 180);
    if (b.newInvite) g.invite = rid(5);
    save(); sync();
  },
  guildDelete(user, b) {
    const g = ownGuild(user, b.guild);
    leaveVoiceWhere((c) => g.channels.some((ch) => ch.id === c.voice));
    g.channels.forEach((ch) => delete db.messages[ch.id]);
    delete db.guilds[g.id];
    save(); sync();
  },
  guildLeave(user, b) {
    const g = member(user, b.guild);
    if (g.owner === user) fail('Sunucu sahibi ayrılamaz, sunucuyu silebilir');
    g.members = g.members.filter((m) => m !== user);
    delete g.memberRoles[user];
    checkVoice();
    save(); sync();
  },
  kick(user, b) {
    const g = member(user, b.guild, 'kick');
    if (b.user === user || b.user === g.owner || !g.members.includes(b.user)) fail('Bu üye atılamaz');
    if (g.owner !== user && ['channels', 'messages', 'kick', 'manage'].some((p) => can(g, b.user, p))) fail('Yetkili birini sadece sahip atabilir');
    g.members = g.members.filter((m) => m !== b.user);
    delete g.memberRoles[b.user];
    if (b.ban) g.bans.push(b.user);
    audit(g,user,b.ban?'Üyeyi yasakladı':'Üyeyi attı',b.user);
    checkVoice();
    save(); sync();
  },
  unban(user, b) {
    const g = member(user, b.guild, 'kick');
    g.bans = g.bans.filter((x) => x !== b.user);
    save(); sync();
  },
  timeout(user, b) {
    const g = member(user, b.guild, 'kick');
    if (b.user === g.owner || !g.members.includes(b.user) || (g.owner !== user && ['channels', 'messages', 'kick', 'manage'].some((p) => can(g, b.user, p)))) fail('Bu üye susturulamaz');
    const minutes = Math.min(Math.max(Number(b.minutes) || 0, 0), 10080);
    if (minutes) g.timeouts[b.user] = Date.now() + minutes * 60000; else delete g.timeouts[b.user];
    audit(g,user,minutes?'Zaman aşımı verdi':'Zaman aşımını kaldırdı',b.user,minutes+' dakika');
    save(); sync();
  },
  // Rolleri yalnız sahip yönetir; böylece kimse kendine yetki ekleyemez.
  roleSave(user, b) {
    const g = ownGuild(user, b.guild), name = clean(b.name, 24);
    if (!name) fail('Rol adı gerekli');
    const data = { name, color: /^#[0-9a-f]{6}$/i.test(b.color) ? b.color : '#99aab5', perms: PERMS.filter((p) => b.perms?.includes(p)) };
    const role = g.roles.find((r) => r.id === b.role);
    if (role) Object.assign(role, data);
    else { if (g.roles.length >= 20) fail('En fazla 20 rol'); g.roles.push({ id: rid(), ...data }); }
    checkVoice(); save(); sync();
  },
  roleDelete(user, b) {
    const g = ownGuild(user, b.guild);
    // Özel kanal, son rolü silinince herkese açılmasın diye önce uyar.
    if (g.channels.some((c) => c.roles.length === 1 && c.roles[0] === b.role)) fail('Bu rol özel bir kanalın tek rolü. Önce kanalın ayarını değiştir.');
    g.roles = g.roles.filter((r) => r.id !== b.role);
    for (const u of Object.keys(g.memberRoles)) g.memberRoles[u] = g.memberRoles[u].filter((r) => r !== b.role);
    g.channels.forEach((c) => { c.roles = c.roles.filter((r) => r !== b.role); });
    checkVoice(); save(); sync();
  },
  roleAssign(user, b) {
    const g = ownGuild(user, b.guild);
    if (!g.members.includes(b.user)) fail('Üye bulunamadı');
    g.memberRoles[b.user] = g.roles.map((r) => r.id).filter((r) => b.roles?.includes(r));
    checkVoice(); save(); sync();
  },
  voiceMove(user, b) {
    const g = member(user, b.guild, 'voice');
    const channel = g.channels.find(ch => ch.id === b.channel && ch.type === 'voice');
    if (!channel) fail('Ses kanalı bulunamadı');
    const live = [...conns.values()].filter(c => c.voice === b.channel).map(c => c.user);
    if (!live.includes(b.user) || b.user === user) fail('Taşınacak üye bu ses kanalında değil');
    const order = [...new Set([...(g.voiceOrder?.[b.channel] || []), ...live])].filter(id => live.includes(id));
    const from = order.indexOf(b.user);
    const to = Math.max(0, Math.min(order.length - 1, from + (b.direction === 'up' ? -1 : 1)));
    if (from !== to) { order.splice(from, 1); order.splice(to, 0, b.user); }
    g.voiceOrder ||= {}; g.voiceOrder[b.channel] = order; save(); sync();
    return { order };
  },
  categoryAdd(user, b) {
    const g = member(user, b.guild, 'channels'), name = clean(b.name, 30);
    if (!name) fail('Kategori adı gerekli');
    g.categories ||= [];
    if (g.categories.length >= 20) fail('Kategori sınırı doldu');
    const type = b.type === 'voice' ? 'voice' : 'text';
    g.categories.push({ id: rid(), name, type });
    save(); sync();
  },
  categoryEdit(user, b) {
    const g = member(user, b.guild, 'channels');
    const cat = (g.categories || []).find((c) => c.id === b.category);
    if (!cat) fail('Kategori bulunamadı');
    cat.name = clean(b.name, 30) || cat.name;
    save(); sync();
  },
  categoryDelete(user, b) {
    const g = member(user, b.guild, 'channels');
    if (!(g.categories || []).some((c) => c.id === b.category)) fail('Kategori bulunamadı');
    g.categories = g.categories.filter((c) => c.id !== b.category);
    g.channels.forEach((c) => { if (c.categoryId === b.category) c.categoryId = ''; });
    save(); sync();
  },
  channelAdd(user, b) {
    const g = member(user, b.guild, 'channels'), name = clean(b.name, 24);
    if (!name) fail('Kanal adı gerekli');
    if (g.channels.length >= 60) fail('Kanal sınırı doldu');
    const type = ['voice','rules','announcement','poll','event'].includes(b.type) ? b.type : 'text';
    const category = (g.categories || []).find((c) => c.id === b.category && c.type === (type === 'voice' ? 'voice' : 'text'));
    g.channels.push({ ...newChannel(name, type, category?.id || ''), emoji: clean(b.emoji, 8) });
    save(); sync();
  },
  channelEdit(user, b) {
    const g = member(user, b.guild, 'channels');
    const ch = g.channels.find((c) => c.id === b.channel);
    if (!ch) fail('Kanal bulunamadı');
    ch.name = clean(b.name, 24) || ch.name;
    ch.emoji = clean(b.emoji, 8);
    const category = (g.categories || []).find((c) => c.id === b.category && c.type === (ch.type === 'voice' ? 'voice' : 'text'));
    ch.categoryId = category?.id || '';
    ch.roles = g.roles.map((r) => r.id).filter((r) => b.roles?.includes(r));
    ch.locked = ['rules','announcement'].includes(ch.type) ? true : !!b.locked;
    checkVoice(); save(); sync();
  },
  channelDelete(user, b) {
    const g = member(user, b.guild, 'channels');
    leaveVoiceWhere((c) => c.voice === b.channel && g.channels.some((x) => x.id === b.channel));
    if (g.channels.some((c) => c.id === b.channel)) delete db.messages[b.channel];
    g.channels = g.channels.filter((c) => c.id !== b.channel);
    save(); sync();
  },
  commandSave(user, b) {
    const g = member(user, b.guild, 'manage');
    const name = '!' + clean(b.name, 20).toLowerCase().replace(/^[!/]+/, '').replace(/\s+/g, '');
    const reply = clean(b.reply, 500);
    g.commands = g.commands.filter((c) => c.name !== name);
    if (reply && name.length > 1) { if (g.commands.length >= 30) fail('En fazla 30 komut'); g.commands.push({ name, reply }); }
    save(); sync();
  },
  botAdd(user, b) {
    const g = member(user, b.guild, 'manage'), name = clean(b.name, 24);
    const ch = g.channels.find((c) => c.id === b.channel && c.type === 'text' && canSee(g, user, c));
    if (!name || !ch) fail('Bot adı ve yazı kanalı gerekli');
    if (g.bots.length >= 10) fail('En fazla 10 bot');
    g.bots.push({ token: rid(20), name, channel: ch.id });
    save(); sync();
  },
  botDelete(user, b) {
    const g = member(user, b.guild, 'manage');
    g.bots = g.bots.filter((x) => x.token !== b.bot);
    save(); sync();
  },

  dm(user, b) {
    limit('dm' + user, 20, 60000);
    const username = clean(b.username, 20).toLowerCase().replace(/^@/, '');
    const other = Object.keys(db.users).find((i) => db.users[i].username === username);
    if (!other || other === user) fail('Kullanıcı bulunamadı');
    if ((db.blocks?.[user] || []).includes(other) || (db.blocks?.[other] || []).includes(user)) fail('Bu kullanıcıyla mesajlaşamazsın');
    const pair = [user, other].sort(), id = 'dm-' + pair.join('-');
    db.dms[id] = pair;
    save(); sync();
    return { channel: id };
  },

  saveMessage(user, b) {
    const info = access(user, b.channel);
    const msg = (db.messages[b.channel] || []).find(m => m.id === b.id);
    if (!msg) fail('Mesaj bulunamadı');
    const list = (db.savedMessages[user] ||= []);
    const old = list.find(x => x.messageId === msg.id && x.channel === b.channel);
    if (old) { db.savedMessages[user] = list.filter(x => x !== old); save(); return { saved:false }; }
    list.unshift({ id:rid(10), messageId:msg.id, channel:b.channel, channelName:info.channel?.name || 'Özel mesaj', guildName:info.guild?.name || '', text:clean(msg.text || msg.poll?.question || msg.file?.name || 'Ek',2000), author:msg.bot || db.users[msg.user]?.name || 'Kullanıcı', time:msg.time, savedAt:Date.now() });
    if (list.length > 500) list.length = 500; save(); return { saved:true };
  },
  savedMessageList(user) { return { items:(db.savedMessages[user] || []).slice(0,500) }; },
  savedMessageDelete(user,b) { const list=db.savedMessages[user]||[]; db.savedMessages[user]=list.filter(x=>x.id!==b.id); save(); return {ok:true}; },
  userDataExport(user) {
    const u=db.users[user]; if(!u) fail('Kullanıcı bulunamadı');
    const messages=[]; for(const [channel,list] of Object.entries(db.messages)) { try { const info=access(user,channel); if(info.users.includes(user)) messages.push({channel:info.channel?.name||'DM',guild:info.guild?.name||'',messages:list.filter(m=>m.user===user || !m.user).map(m=>({...m}))}); } catch {} }
    return { export:{ exportedAt:new Date().toISOString(), profile:{username:u.username,name:u.name,about:u.about,status:u.status}, posts:(db.posts||[]).filter(p=>p.user===user), savedMessages:db.savedMessages[user]||[], messages } };
  },
  guildAuditList(user,b) { const g=member(user,b.guild,'manage'); if(g.owner!==user && !can(g,user,'manage')) fail('Denetim kayıtları için yönetim yetkisi gerekli'); return { logs:(db.auditLogs[g.id]||[]).slice(-200).reverse() }; },
  guildBackup(user,b) { const g=member(user,b.guild); if(g.owner!==user && !can(g,user,'manage')) fail('Sunucu yedeği için yönetim yetkisi gerekli'); return { backup:{ format:'muhabbet-guild-backup-v1', exportedAt:new Date().toISOString(), guild:{...g}, channels:Object.fromEntries(g.channels.map(c=>[c.id,{channel:{...c},messages:(db.messages[c.id]||[]).map(m=>({...m}))}])) } }; },
  guildModerationGet(user,b) { const g=member(user,b.guild,'manage'); return { settings:db.guildModeration[g.id]||{enabled:true,duplicateWindow:15000,duplicateCount:4,linkFlood:false,blockedWords:[]} }; },
  guildModerationSave(user,b) { const g=member(user,b.guild,'manage'); const x=b.settings||{}; const words=Array.isArray(x.blockedWords)?x.blockedWords.map(w=>clean(w,40).toLocaleLowerCase('tr-TR')).filter(Boolean).slice(0,30):[]; db.guildModeration[g.id]={enabled:x.enabled!==false,duplicateWindow:Math.min(Math.max(Number(x.duplicateWindow)||15000,5000),60000),duplicateCount:Math.min(Math.max(Number(x.duplicateCount)||4,3),10),linkFlood:!!x.linkFlood,blockedWords:words}; audit(g,user,'Otomatik moderasyon ayarlarını değiştirdi'); save(); return {settings:db.guildModeration[g.id]}; },
  guildBackupRestore(user,b) { const g=member(user,b.guild,'manage'), backup=b.backup; if(!backup||backup.format!=='muhabbet-guild-backup-v1'||backup.guild?.id!==g.id||!backup.channels||typeof backup.channels!=='object') fail('Yedek bu sunucuya ait değil veya biçimi geçersiz'); if(g.owner!==user&&!can(g,user,'manage')) fail('Yedeği geri yüklemek için yönetim yetkisi gerekli'); const channels=Object.values(backup.channels).slice(0,100); if(channels.some(x=>!x.channel?.id||!Array.isArray(x.messages))) fail('Yedek içeriği doğrulanamadı'); for(const item of channels){const live=g.channels.find(c=>c.id===item.channel.id); if(live) Object.assign(live,item.channel); else if(g.channels.length<100)g.channels.push(item.channel); db.messages[item.channel.id]=item.messages.slice(-5000); } audit(g,user,'Sunucu yedeğini geri yükledi','',`${channels.length} kanal`); save(); sync(); return {ok:true,channels:channels.length}; },
  history(user, b) {
    access(user, b.channel);
    return { messages: db.messages[b.channel] || [] };
  },
  async message(user, b) {
    const info = access(user, b.channel);
    if (info.dm && info.users.some(id => id !== user && ((db.blocks?.[user] || []).includes(id) || (db.blocks?.[id] || []).includes(user)))) fail('Bu kullanıcıyla mesajlaşma kapalı');
    if (info.type === 'voice') fail('Ses kanalına yazılamaz');
    const g = info.guild;
    if (g && g.timeouts[user] > Date.now()) fail('Bu sunucuda geçici olarak susturuldun');
    if (info.channel?.locked && !can(g, user, 'messages')) fail('Bu kanala sadece yetkililer yazabilir');
    limit('msg' + user, 8, 5000);
    const text = clean(b.text, 2000);
    if (g && text) { const mod=db.guildModeration[g.id]||{enabled:true,duplicateWindow:15000,duplicateCount:4,blockedWords:[]}; if(mod.enabled){ const lower=text.toLocaleLowerCase('tr-TR'); if((mod.blockedWords||[]).some(w=>w&&lower.includes(w))) fail('Mesaj sunucunun otomatik moderasyon filtresine takıldı'); const key='flood:'+g.id+':'+user, now=Date.now(), hist=(hits.get(key)||[]).filter(x=>now-x.time<(mod.duplicateWindow||15000)); const sig=sha(lower.replace(/\s+/g,' ').trim()); const same=hist.filter(x=>x.sig===sig).length; if(same>=((mod.duplicateCount||4)-1)) fail('Spam/flood koruması aynı mesajı çok sık göndermeni engelledi'); hist.push({time:now,sig}); hits.set(key,hist); if(mod.linkFlood && (text.match(/https?:\/\//gi)||[]).length>3) fail('Çok sayıda bağlantı içeren mesaj engellendi'); } }
    if (g) { const taggedRoles=[...text.matchAll(/<@&([a-f0-9]+)>/gi)].map(m=>m[1]); if(taggedRoles.length && !can(g,user,'mention')) fail('Rol etiketlemek için rolünde Etiketleme izni olmalı'); if(taggedRoles.some(id=>!g.roles.some(r=>r.id===id))) fail('Etiketlenen rol bulunamadı'); }
    const up = b.file && uploads.get(b.file);
    const file = up && up.user === user ? { id: b.file, name: up.name, type: up.type, size: up.size } : null;
    if (!text && !file) return;
    const run = !file && /^[\/!]/.test(text) ? command(user, b.channel, info, text) : null;
    const reply = (db.messages[b.channel] || []).find((m) => m.id === b.reply);
    // Anket komutu kendi mesajını oluşturur; diğer komutlar önce yazılan görünür.
    if (!run || !text.toLowerCase().startsWith('/anket')) post(b.channel, info, { user, text, file, reply: reply ? reply.id : null });
    if (file) uploads.delete(b.file);
    run?.();
    if (g) addXp(g, user, b.channel, info);
  },
  vote(user, b) {
    const info = access(user, b.channel);
    limit('vote' + user, 20, 5000);
    const msg = (db.messages[b.channel] || []).find((m) => m.id === b.id);
    const option = msg?.poll?.options[b.option];
    if (!option) return;
    const had = option.votes.includes(user);
    msg.poll.options.forEach((o) => { o.votes = o.votes.filter((v) => v !== user); });
    if (!had) option.votes.push(user);
    save();
    toUsers(info.users, 'update', { channel: b.channel, message: msg });
  },
  pin(user, b) {
    const info = access(user, b.channel);
    if (info.guild && !can(info.guild, user, 'messages')) fail('Sabitlemek için yetkin yok');
    const msg = (db.messages[b.channel] || []).find((m) => m.id === b.id);
    if (!msg) return;
    msg.pinned = !msg.pinned;
    save();
    toUsers(info.users, 'update', { channel: b.channel, message: msg });
  },
  sound(user, b) {
    const c = conns.get(b.conn);
    limit('sound' + user, 4, 5000);
    if (c?.user !== user || !c.voice || !['alkis', 'korna', 'davul', 'zil', 'huzun', 'zafer'].includes(b.sound)) return;
    conns.forEach((o) => o.voice === c.voice && send(o, 'sound', { sound: b.sound, user }));
  },
  draw(user, b) {
    const info = access(user, b.channel);
    limit('draw' + user, 60, 3000);
    const board = boards.get(b.channel) || [];
    boards.set(b.channel, board);
    if (b.clear) board.length = 0;
    else {
      const l = b.line;
      if (!l || !/^#[0-9a-f]{6}$/i.test(l.color) || !Array.isArray(l.points) || l.points.length > 400 || !l.points.every((n) => Number.isFinite(n))) return;
      board.push({ color: l.color, size: Math.min(Math.max(Number(l.size) || 3, 1), 40), points: l.points });
      if (board.length > 2000) board.shift();
    }
    toUsers(info.users, 'draw', { channel: b.channel, clear: !!b.clear, line: b.clear ? null : board.at(-1) });
  },
  board(user, b) { access(user, b.channel); return { lines: boards.get(b.channel) || [] }; },
  edit(user, b) {
    const info = access(user, b.channel);
    const msg = (db.messages[b.channel] || []).find((m) => m.id === b.id);
    const text = clean(b.text, 2000);
    if (!msg || msg.user !== user || msg.poll || !text) fail('Bu mesaj düzenlenemez');
    Object.assign(msg, { text, edited: true });
    save();
    toUsers(info.users, 'update', { channel: b.channel, message: msg });
  },
  remove(user, b) {
    const info = access(user, b.channel);
    const list = db.messages[b.channel] || [];
    const msg = list.find((m) => m.id === b.id);
    if (!msg || (msg.user !== user && !(info.guild && can(info.guild, user, 'messages')))) fail('Bu mesaj silinemez');
    db.messages[b.channel] = list.filter((m) => m !== msg);
    save();
    toUsers(info.users, 'remove', { channel: b.channel, id: msg.id });
  },
  react(user, b) {
    const info = access(user, b.channel);
    limit('react' + user, 20, 5000);
    const msg = (db.messages[b.channel] || []).find((m) => m.id === b.id);
    if (!msg || typeof b.emoji !== 'string' || [...b.emoji].length > 16 || !/\p{Extended_Pictographic}/u.test(b.emoji)) return;
    const who = new Set(msg.reactions[b.emoji]);
    who.has(user) ? who.delete(user) : who.add(user);
    if (who.size) msg.reactions[b.emoji] = [...who]; else delete msg.reactions[b.emoji];
    save();
    toUsers(info.users, 'update', { channel: b.channel, message: msg });
  },
  typing(user, b) {
    const info = access(user, b.channel);
    toUsers(info.users.filter((u) => u !== user), 'typing', { channel: b.channel, user });
  },

  voice(user, b) {
    const c = conns.get(b.conn);
    if (!c || c.user !== user) fail('Bağlantı yok');
    if (b.channel) {
      const info = access(user, b.channel);
      if (info.type === 'text') fail('Bu bir yazı kanalı');
      // Aynı hesap iki yerden aramaya giremez.
      leaveVoiceWhere((o) => o.user === user && o !== c);
      const fresh = c.voice !== b.channel;
      c.voice = b.channel;
      if (info.dm && fresh) toUsers(info.users.filter((u) => u !== user), 'ring', { channel: b.channel, user });
    } else c.voice = null;
    Object.assign(c, { muted: !!b.muted, deaf: !!b.deaf, cam: c.voice ? clean(b.cam, 64) || null : null, screen: c.voice ? clean(b.screen, 64) || null : null });
    sync();
  },
  signal(user, b) {
    const c = conns.get(b.conn), to = conns.get(b.to);
    if (c?.user === user && to && c.voice && c.voice === to.voice) send(to, 'signal', { from: c.id, data: b.data });
  },
};
function newSession(user) {
  const token = rid(24);
  db.sessions[sha(token)] = user;
  const keys = Object.keys(db.sessions).filter((k) => db.sessions[k] === user);
  keys.slice(0, -10).forEach((k) => delete db.sessions[k]);
  save();
  return { token };
}

// ---------- HTTP ----------
const reply = (res, status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
const ICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" rx="22" fill="#5865f2"/><text x="50" y="68" font-size="52" text-anchor="middle">💬</text></svg>';
const STATIC = {
  '/icon.svg': ['image/svg+xml', ICON],
  '/manifest.json': ['application/manifest+json', JSON.stringify({ name: 'Muhabbet', short_name: 'Muhabbet', start_url: '/', display: 'standalone', background_color: '#1e1f22', theme_color: '#1e1f22', icons: [{ src: '/icon.svg', sizes: 'any', type: 'image/svg+xml' }] })],
  '/sw.js': ['text/javascript', "self.addEventListener('fetch', () => {});"],
};

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  if (req.method === 'GET') {
    if (url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return fs.createReadStream(path.join(__dirname, 'index.html')).pipe(res);
    }
    if (has(STATIC, url.pathname)) {
      res.writeHead(200, { 'Content-Type': STATIC[url.pathname][0] });
      return res.end(STATIC[url.pathname][1]);
    }
    if (url.pathname.startsWith('/media/')) {
      const id = url.pathname.slice(7);
      if (!/^[0-9a-f]{32}$/.test(id)) return reply(res, 404, {});
      let data = media.get(id);
      if (!data && REDIS_URL && db.mediaIndex.some((x) => x[0] === id)) {
        data = await redis('GET', 'm:' + id);
        if (data) media.set(id, data);
      }
      if (!data) return reply(res, 404, {});
      const [head, body] = data.split(',');
      const mime = head.slice(5, head.indexOf(';')), buf = Buffer.from(body, 'base64');
      // Yalnız resim, ses ve video sayfada açılır; diğer her şey indirilir.
      const inline = /^(image\/(jpeg|png|webp|gif)|video\/(mp4|webm|ogg|quicktime)|audio\/(mpeg|ogg|wav|webm|mp4))$/.test(mime);
      const headers = { 'Content-Type': inline ? mime : 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=31536000', 'Accept-Ranges': 'bytes' };
      if (!inline) headers['Content-Disposition'] = `attachment; filename*=UTF-8''${encodeURIComponent(url.searchParams.get('ad') || 'dosya')}`;
      const range = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range || '');
      if (range && Number(range[1]) < buf.length) {
        const start = Number(range[1]), end = Math.min(range[2] ? Number(range[2]) : buf.length - 1, buf.length - 1);
        if (end >= start) {
          res.writeHead(206, { ...headers, 'Content-Range': `bytes ${start}-${end}/${buf.length}` });
          return res.end(buf.subarray(start, end + 1));
        }
      }
      res.writeHead(200, headers);
      return res.end(buf);
    }
    if (url.pathname === '/api/events') {
      const ticket = url.searchParams.get('ticket'), user = tickets.get(ticket);
      tickets.delete(ticket);
      if (!user) return reply(res, 403, {});
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no' });
      const c = { id: rid(), user, res, voice: null, muted: false, deaf: false, cam: null, screen: null };
      conns.set(c.id, c);
      send(c, 'hello', { conn: c.id, ice: ICE });
      send(c, 'sync', snapshot(user));
      sync();
      const ping = setInterval(() => res.write('event: ping\ndata: 1\n\n'), 20000);
      res.on('close', () => { clearInterval(ping); conns.delete(c.id); sync(); });
      return;
    }
  }
  if (req.method === 'POST' && url.pathname === '/api/upload') {
    const user = db.sessions[sha(String(req.headers['x-token']))];
    if (!user) return reply(res, 401, { error: 'Oturum yok' });
    try {
      limit('up' + user, 8, 60000);
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > FILE_LIMIT) fail('Dosya en fazla 5 MB olabilir');
        chunks.push(chunk);
      }
      if (!size) fail('Dosya boş');
      let name = 'dosya';
      try { name = clean(decodeURIComponent(req.headers['x-name']), 100) || name; } catch {}
      const type = /^[\w.+-]+\/[\w.+-]+$/.test(req.headers['content-type']) ? req.headers['content-type'] : 'application/octet-stream';
      const id = await storeMedia(`data:${type};base64,${Buffer.concat(chunks).toString('base64')}`);
      uploads.set(id, { user, name, type, size });
      return reply(res, 200, { id });
    } catch (e) {
      if (!e.user) console.log(e);
      return reply(res, 400, { error: e.user ? e.message : 'Yükleme başarısız' });
    }
  }
  // Bot adresi: POST /api/bot/<anahtar>  {"text":"..."}
  if (req.method === 'POST' && url.pathname.startsWith('/api/bot/')) {
    const key = url.pathname.slice(9);
    const g = Object.values(db.guilds).find((x) => x.bots.some((b) => b.token === key));
    if (!g) return reply(res, 404, { error: 'Bot bulunamadı' });
    const bot = g.bots.find((b) => b.token === key);
    let raw = '';
    for await (const chunk of req) { raw += chunk; if (raw.length > 10000) return req.destroy(); }
    try {
      limit('bot' + key, 10, 10000);
      const text = clean(JSON.parse(raw).text, 2000), info = channelInfo(bot.channel);
      if (!text || !info) fail('text alanı gerekli');
      say(bot.channel, info, text, bot.name);
      return reply(res, 200, { ok: true });
    } catch (e) { return reply(res, 400, { error: e.user ? e.message : 'Geçersiz istek' }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/rpc') {
    let size = 0;
    const chunks = [];
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 1000000) return req.destroy();
      chunks.push(chunk);
    }
    try {
      const body = JSON.parse(Buffer.concat(chunks).toString());
      if (!has(ops, body.op)) return reply(res, 400, { error: 'Bilinmeyen işlem' });
      let user = null;
      if (!['login', 'register', 'reset'].includes(body.op)) {
        user = db.sessions[sha(String(body.token))];
        if (!user) return reply(res, 401, { error: 'Oturum süresi doldu, tekrar giriş yap' });
      }
      const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0];
      return reply(res, 200, (await ops[body.op](user, body, ip)) || {});
    } catch (e) {
      if (!e.user) console.log(e);
      return reply(res, 400, { error: e.user ? e.message : 'Bir şeyler ters gitti' });
    }
  }
  reply(res, 404, {});
}

function upgrade() {
  db.posts ||= []; db.follows ||= {}; db.notifications ||= {}; db.mediaIndex ||= []; db.stories ||= []; db.blocks ||= {}; db.reports ||= []; db.followRequests ||= {};
  for (const g of Object.values(db.guilds)) {
    g.roles ||= []; g.memberRoles ||= {}; g.voiceOrder ||= {}; g.bots ||= []; g.commands ||= []; g.xp ||= {}; g.timeouts ||= {}; g.categories ||= []; g.description ||= '';
    for (const c of g.channels) { c.roles ||= []; c.pins ||= []; c.categoryId ||= ''; c.type ||= 'text'; }
    // Eski sunucular için Discord benzeri varsayılan kanal kategorileri oluştur.
    for (const type of ['text','voice']) {
      const matching = g.channels.filter(c => (type === 'voice' ? c.type === 'voice' : c.type !== 'voice'));
      let cat = g.categories.find(c => c.type === type);
      if (matching.length && !cat) { cat = {id:rid(),name:type === 'voice' ? 'SES KANALLARI' : 'METİN KANALLARI',type}; g.categories.push(cat); }
      if (cat) matching.forEach(c => { if (!c.categoryId) c.categoryId = cat.id; });
    }
  }
  db.reminders ||= []; db.savedMessages ||= {}; db.auditLogs ||= {}; db.guildModeration ||= {};
}

load().then(() => {
  upgrade();
  http.createServer((req, res) => handle(req, res).catch((e) => { console.log(e); res.destroy(); }))
    .listen(PORT, () => console.log(`Site hazır: http://localhost:${PORT} (kayıt: ${REDIS_URL ? 'Upstash' : 'dosya'})`));
}).catch((e) => { console.log('Veriler okunamadı:', e.message); process.exit(1); });
