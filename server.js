const express = require('express');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Server } = require('socket.io');

// Tự động nạp file .env khi chạy local (không cần cài thêm gói dotenv)
(function loadEnvFile() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  try {
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq === -1) continue;
      const key = line.slice(0, eq).trim();
      let val = line.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (key && process.env[key] === undefined) process.env[key] = val;
    }
  } catch (e) {
    console.warn('Không đọc được file .env:', e.message);
  }
})();

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST'] },
  maxHttpBufferSize: 1e6,
  pingInterval: 10000,
  pingTimeout: 25000
});

app.set('trust proxy', 1);
app.use(express.json({ limit: '256kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

// ============================================================================
// HÀM GỌI HTTPS JSON CHUNG (KHÔNG CẦN CÀI THÊM THƯ VIỆN NGOÀI)
// ============================================================================
function requestJson(url, { method = 'GET', headers = {}, body = null, timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const payload = body !== null && body !== undefined ? JSON.stringify(body) : null;
    const reqHeaders = { ...headers };
    if (payload) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    const lib = u.protocol === 'http:' ? http : https;
    const req = lib.request({
      hostname: u.hostname,
      port: u.port || (u.protocol === 'http:' ? 80 : 443),
      path: u.pathname + u.search,
      method,
      headers: reqHeaders,
      timeout: timeoutMs
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error(`HTTP ${res.statusCode}: ${data.slice(0, 200)}`));
        }
        if (!data.trim()) return resolve(null);
        try { resolve(JSON.parse(data)); }
        catch (err) { reject(err); }
      });
    });
    req.on('timeout', () => { req.destroy(new Error('Request timeout')); });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

// ============================================================================
// BẢO MẬT MẬT KHẨU & TOKEN ĐĂNG NHẬP QUẢN LÝ (STATELESS HMAC - SỐNG QUA RESTART)
// ============================================================================
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'admin').trim().toLowerCase();
const ADMIN_PASSWORD = (process.env.ADMIN_PASSWORD || 'admin123').trim();
const SESSION_SECRET = (process.env.SESSION_SECRET || process.env.SUPABASE_KEY || ADMIN_PASSWORD || 'vietmeet-secret-key').trim();

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify({
    ...payloadObj,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000 // 7 ngày
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch (e) {
    return null;
  }
}

function getAuthManager(req) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  return verifyToken(token);
}

function requireManager(req, res, next) {
  const manager = getAuthManager(req);
  if (!manager) return res.status(401).json({ error: 'Vui lòng đăng nhập tài khoản Quản lý.' });
  req.manager = manager;
  next();
}

function requireAdmin(req, res, next) {
  const manager = getAuthManager(req);
  if (!manager) return res.status(401).json({ error: 'Vui lòng đăng nhập.' });
  if (manager.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin chính mới có quyền này.' });
  req.manager = manager;
  next();
}

// ============================================================================
// LỚP LƯU TRỮ DỮ LIỆU: SUPABASE REST API (TỰ FALLBACK RAM NẾU CHẠY LOCAL)
// ============================================================================
const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
const SUPABASE_KEY = (process.env.SUPABASE_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const USE_SUPABASE = Boolean(SUPABASE_URL && SUPABASE_KEY);

// Bộ nhớ dự phòng khi chưa cấu hình Supabase
const memStore = {
  managers: [],
  meetings: []
};

async function sbRequest(tablePath, { method = 'GET', body = null, prefer = '' } = {}) {
  const headers = {
    apikey: SUPABASE_KEY,
    Authorization: `Bearer ${SUPABASE_KEY}`
  };
  if (prefer) headers.Prefer = prefer;
  return requestJson(`${SUPABASE_URL}/rest/v1/${tablePath}`, { method, headers, body });
}

const db = {
  async findManagerByUsername(username) {
    const u = String(username || '').trim().toLowerCase();
    if (!u) return null;
    if (USE_SUPABASE) {
      const rows = await sbRequest(`managers?username=eq.${encodeURIComponent(u)}&select=*&limit=1`);
      return Array.isArray(rows) && rows[0] ? rows[0] : null;
    }
    return memStore.managers.find((m) => m.username === u) || null;
  },

  async listManagers() {
    if (USE_SUPABASE) {
      const rows = await sbRequest('managers?select=id,username,display_name,role,created_at&order=created_at.asc');
      return Array.isArray(rows) ? rows : [];
    }
    return memStore.managers.map(({ password_hash, ...rest }) => rest);
  },

  async createManager({ username, display_name, password, role = 'manager' }) {
    const row = {
      username: String(username).trim().toLowerCase(),
      display_name: sanitizeName(display_name),
      password_hash: hashPassword(password),
      role: role === 'admin' ? 'admin' : 'manager'
    };
    if (USE_SUPABASE) {
      const res = await sbRequest('managers', {
        method: 'POST',
        body: row,
        prefer: 'return=representation'
      });
      const created = Array.isArray(res) ? res[0] : res;
      if (created) delete created.password_hash;
      return created;
    }
    const created = { id: crypto.randomUUID(), ...row, created_at: new Date().toISOString() };
    memStore.managers.push(created);
    const { password_hash, ...safe } = created;
    return safe;
  },

  async deleteManager(id) {
    if (USE_SUPABASE) {
      await sbRequest(`managers?id=eq.${encodeURIComponent(id)}&role=neq.admin`, { method: 'DELETE' });
      return;
    }
    memStore.managers = memStore.managers.filter((m) => !(m.id === id && m.role !== 'admin'));
  },

  async listMeetings() {
    if (USE_SUPABASE) {
      const rows = await sbRequest('meetings?select=*&order=scheduled_at.desc&limit=100');
      return Array.isArray(rows) ? rows : [];
    }
    return [...memStore.meetings].sort((a, b) => new Date(b.scheduled_at) - new Date(a.scheduled_at));
  },

  async findMeetingByCode(roomCode) {
    const code = sanitizeRoomId(roomCode);
    if (!code) return null;
    if (USE_SUPABASE) {
      const rows = await sbRequest(`meetings?room_code=eq.${encodeURIComponent(code)}&select=*&limit=1`);
      return Array.isArray(rows) && rows[0] ? rows[0] : null;
    }
    return memStore.meetings.find((m) => m.room_code === code) || null;
  },

  async createMeeting(meeting) {
    if (USE_SUPABASE) {
      const res = await sbRequest('meetings', {
        method: 'POST',
        body: meeting,
        prefer: 'return=representation'
      });
      return Array.isArray(res) ? res[0] : res;
    }
    const created = { id: crypto.randomUUID(), created_at: new Date().toISOString(), ...meeting };
    memStore.meetings.push(created);
    return created;
  },

  async updateMeetingStatus(roomCode, status) {
    const code = sanitizeRoomId(roomCode);
    if (USE_SUPABASE) {
      const res = await sbRequest(`meetings?room_code=eq.${encodeURIComponent(code)}`, {
        method: 'PATCH',
        body: { status },
        prefer: 'return=representation'
      });
      return Array.isArray(res) ? res[0] : res;
    }
    const item = memStore.meetings.find((m) => m.room_code === code);
    if (item) item.status = status;
    return item || null;
  },

  async deleteMeeting(roomCode) {
    const code = sanitizeRoomId(roomCode);
    if (USE_SUPABASE) {
      await sbRequest(`meetings?room_code=eq.${encodeURIComponent(code)}`, { method: 'DELETE' });
      return;
    }
    memStore.meetings = memStore.meetings.filter((m) => m.room_code !== code);
  }
};

// ============================================================================
// CẤU HÌNH STUN / TURN (CLOUDFLARE 1TB -> METERED API -> STATIC ENV -> STUN)
// ============================================================================
const DEFAULT_STUN_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' }
];

let cfTurnCache = { expiresAt: 0, iceServers: null };
let meteredCache = { expiresAt: 0, iceServers: null };

async function getIceConfig() {
  const cfKeyId = (process.env.CF_TURN_KEY_ID || '').trim();
  const cfToken = (process.env.CF_TURN_API_TOKEN || '').trim();

  if (cfKeyId && cfToken) {
    if (cfTurnCache.iceServers && Date.now() < cfTurnCache.expiresAt) {
      return { iceServers: cfTurnCache.iceServers, turnConfigured: true, source: 'cloudflare-turn' };
    }
    try {
      const cfUrl = `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(cfKeyId)}/credentials/generate-ice-servers`;
      const result = await requestJson(cfUrl, {
        method: 'POST',
        headers: { Authorization: `Bearer ${cfToken}` },
        body: { ttl: 14400 }
      });
      const cfServers = Array.isArray(result?.iceServers)
        ? result.iceServers
        : (result?.iceServers ? [result.iceServers] : []);
      if (cfServers.length > 0) {
        // Cloudflare đã trả sẵn cả STUN + TURN đầy đủ (UDP/TCP/TLS), không cần nhồi thêm STUN phụ làm chậm ICE
        cfTurnCache = { expiresAt: Date.now() + 60 * 60 * 1000, iceServers: cfServers };
        return { iceServers: cfServers, turnConfigured: true, source: 'cloudflare-turn' };
      }
    } catch (err) {
      console.error('[TURN] Lỗi gọi Cloudflare TURN API:', err.message);
    }
  }

  const meteredDomain = (process.env.METERED_DOMAIN || '').trim().replace(/^https?:\/\//, '').replace(/\/+$/, '');
  const meteredApiKey = (process.env.METERED_API_KEY || '').trim();
  if (meteredDomain && meteredApiKey) {
    if (meteredCache.iceServers && Date.now() < meteredCache.expiresAt) {
      return { iceServers: meteredCache.iceServers, turnConfigured: true, source: 'metered-api' };
    }
    try {
      const apiUrl = `https://${meteredDomain}/api/v1/turn/credentials?apiKey=${encodeURIComponent(meteredApiKey)}`;
      const remoteServers = await requestJson(apiUrl);
      if (Array.isArray(remoteServers) && remoteServers.length > 0) {
        const merged = [...DEFAULT_STUN_SERVERS, ...remoteServers];
        meteredCache = { expiresAt: Date.now() + 10 * 60 * 1000, iceServers: merged };
        return { iceServers: merged, turnConfigured: true, source: 'metered-api' };
      }
    } catch (err) {
      console.error('[TURN] Lỗi gọi Metered API:', err.message);
    }
  }

  const turnUser = (process.env.TURN_USER || '').trim();
  const turnPass = (process.env.TURN_PASS || '').trim();
  if (turnUser && turnPass) {
    const customUrls = (process.env.TURN_URLS || '').split(',').map((u) => u.trim()).filter(Boolean);
    const turnUrls = customUrls.length > 0 ? customUrls : [
      'turn:global.relay.metered.ca:80',
      'turn:global.relay.metered.ca:80?transport=tcp',
      'turn:global.relay.metered.ca:443',
      'turns:global.relay.metered.ca:443?transport=tcp'
    ];
    return {
      iceServers: [
        ...DEFAULT_STUN_SERVERS,
        ...turnUrls.map((urls) => ({ urls, username: turnUser, credential: turnPass }))
      ],
      turnConfigured: true,
      source: 'static-env'
    };
  }

  return { iceServers: DEFAULT_STUN_SERVERS, turnConfigured: false, source: 'stun-only' };
}

// ============================================================================
// REST API: ĐĂNG NHẬP QUẢN LÝ, QUẢN LÝ TÀI KHOẢN, LỊCH HỌP & ICE CONFIG
// ============================================================================
function sanitizeRoomId(raw) {
  return String(raw || '').trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
}

function sanitizeName(raw) {
  return String(raw || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 40) || 'Khách';
}

function randomRoomCode() {
  const part = (n) => crypto.randomBytes(n).toString('hex').slice(0, n);
  return `${part(3)}-${part(4)}-${part(3)}`;
}

app.get('/api/ice-config', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const config = await getIceConfig();
    res.json(config);
  } catch (err) {
    res.json({ iceServers: DEFAULT_STUN_SERVERS, turnConfigured: false, source: 'stun-fallback' });
  }
});

app.get('/health', (req, res) => {
  res.json({
    ok: true,
    storage: USE_SUPABASE ? 'supabase' : 'memory',
    activeRooms: Object.keys(rooms).length,
    uptimeSec: Math.round(process.uptime())
  });
});

// Giới hạn số lần đăng nhập sai theo IP (chống dò mật khẩu)
const loginAttempts = new Map();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 10;

function getClientIp(req) {
  return String(req.ip || req.socket?.remoteAddress || 'unknown');
}

function isLoginRateLimited(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return false;
  if (Date.now() > rec.resetAt) {
    loginAttempts.delete(ip);
    return false;
  }
  return rec.count >= MAX_LOGIN_ATTEMPTS;
}

function recordFailedLogin(ip) {
  const now = Date.now();
  if (loginAttempts.size > 500) {
    for (const [k, v] of loginAttempts.entries()) {
      if (now > v.resetAt) loginAttempts.delete(k);
    }
  }
  const cur = loginAttempts.get(ip);
  if (!cur || now > cur.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
  } else {
    cur.count += 1;
  }
}

function clearFailedLogin(ip) {
  loginAttempts.delete(ip);
}

// Đăng nhập Quản lý / Admin
app.post('/api/auth/login', async (req, res) => {
  const ip = getClientIp(req);
  if (isLoginRateLimited(ip)) {
    return res.status(429).json({ error: 'Bạn đã nhập sai quá nhiều lần. Vui lòng thử lại sau 15 phút.' });
  }
  try {
    const username = String(req.body?.username || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!username || !password) {
      return res.status(400).json({ error: 'Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.' });
    }

    // Kiểm tra Admin chính cấu hình trong biến môi trường trước
    if (username === ADMIN_USERNAME && password === ADMIN_PASSWORD) {
      clearFailedLogin(ip);
      const token = signToken({ username: ADMIN_USERNAME, displayName: 'Admin chính', role: 'admin' });
      return res.json({
        token,
        manager: { username: ADMIN_USERNAME, displayName: 'Admin chính', role: 'admin' }
      });
    }

    const manager = await db.findManagerByUsername(username);
    if (!manager || !verifyPassword(password, manager.password_hash)) {
      recordFailedLogin(ip);
      return res.status(401).json({ error: 'Sai tên đăng nhập hoặc mật khẩu.' });
    }

    clearFailedLogin(ip);
    const token = signToken({
      username: manager.username,
      displayName: manager.display_name,
      role: manager.role
    });
    res.json({
      token,
      manager: {
        username: manager.username,
        displayName: manager.display_name,
        role: manager.role
      }
    });
  } catch (err) {
    console.error('[Auth Login Error]', err.message);
    res.status(500).json({ error: 'Lỗi đăng nhập máy chủ.' });
  }
});

app.get('/api/auth/me', requireManager, (req, res) => {
  res.json({ manager: req.manager, storage: USE_SUPABASE ? 'supabase' : 'memory' });
});

// Quản lý danh sách Quản lý (chỉ Admin chính)
app.get('/api/managers', requireAdmin, async (req, res) => {
  try {
    const list = await db.listManagers();
    res.json({ managers: list });
  } catch (err) {
    res.status(500).json({ error: 'Không tải được danh sách quản lý.' });
  }
});

app.post('/api/managers', requireAdmin, async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim().toLowerCase().replace(/[^a-z0-9_.-]/g, '');
    const displayName = sanitizeName(req.body?.displayName || username);
    const password = String(req.body?.password || '').trim();

    if (username.length < 3 || password.length < 4) {
      return res.status(400).json({ error: 'Tên đăng nhập (>= 3 ký tự) và mật khẩu (>= 4 ký tự).' });
    }
    if (username === ADMIN_USERNAME) {
      return res.status(400).json({ error: 'Tên đăng nhập này đã là Admin chính.' });
    }
    const existing = await db.findManagerByUsername(username);
    if (existing) {
      return res.status(409).json({ error: 'Tên đăng nhập đã tồn tại.' });
    }

    const created = await db.createManager({ username, display_name: displayName, password, role: 'manager' });
    res.status(201).json({ manager: created });
  } catch (err) {
    console.error('[Create Manager Error]', err.message);
    res.status(500).json({ error: 'Không tạo được tài khoản quản lý.' });
  }
});

app.delete('/api/managers/:id', requireAdmin, async (req, res) => {
  try {
    await db.deleteManager(req.params.id);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Không xóa được tài khoản.' });
  }
});

// Quản lý cuộc họp & Lên lịch
app.get('/api/meetings', requireManager, async (req, res) => {
  try {
    const meetings = await db.listMeetings();
    const enriched = meetings.map((m) => ({
      ...m,
      activeParticipants: rooms[m.room_code] ? Object.keys(rooms[m.room_code]).length : 0,
      waitingCount: waitingRooms[m.room_code] ? Object.keys(waitingRooms[m.room_code]).length : 0
    }));
    res.json({ meetings: enriched });
  } catch (err) {
    console.error('[List Meetings Error]', err.message);
    res.status(500).json({ error: 'Không tải được danh sách cuộc họp.' });
  }
});

app.post('/api/meetings', requireManager, async (req, res) => {
  try {
    const title = String(req.body?.title || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 100) || 'Cuộc họp trực tuyến';
    const startNow = Boolean(req.body?.startNow);
    const scheduledAt = startNow
      ? new Date().toISOString()
      : new Date(req.body?.scheduledAt || Date.now()).toISOString();
    const durationMinutes = Math.max(15, Math.min(480, parseInt(req.body?.durationMinutes || '60', 10) || 60));
    const requireApproval = req.body?.requireApproval !== false;
    const roomCode = randomRoomCode();

    const created = await db.createMeeting({
      room_code: roomCode,
      title,
      scheduled_at: scheduledAt,
      duration_minutes: durationMinutes,
      status: startNow ? 'open' : 'scheduled',
      require_approval: requireApproval,
      host_username: req.manager.username,
      host_name: req.manager.displayName
    });
    res.status(201).json({ meeting: created });
  } catch (err) {
    console.error('[Create Meeting Error]', err.message);
    res.status(500).json({ error: 'Không tạo được lịch họp (kiểm tra lại kết nối Supabase).' });
  }
});

// Mở phòng họp (từ scheduled -> open)
app.post('/api/meetings/:roomCode/open', requireManager, async (req, res) => {
  try {
    const code = sanitizeRoomId(req.params.roomCode);
    const updated = await db.updateMeetingStatus(code, 'open');
    if (!updated) return res.status(404).json({ error: 'Không tìm thấy cuộc họp.' });
    // Thông báo realtime cho những người đang đứng chờ mở phòng
    io.to(`watch:${code}`).emit('meeting-status-changed', { roomCode: code, status: 'open', meeting: updated });
    res.json({ meeting: updated });
  } catch (err) {
    res.status(500).json({ error: 'Không mở được phòng họp.' });
  }
});

// Kết thúc phòng họp
app.post('/api/meetings/:roomCode/end', requireManager, async (req, res) => {
  try {
    const code = sanitizeRoomId(req.params.roomCode);
    const updated = await db.updateMeetingStatus(code, 'ended');
    if (!updated) return res.status(404).json({ error: 'Không tìm thấy cuộc họp.' });
    io.to(code).emit('meeting-ended', { roomCode: code, message: 'Quản lý đã kết thúc cuộc họp.' });
    io.to(`watch:${code}`).emit('meeting-status-changed', { roomCode: code, status: 'ended', meeting: updated });
    delete waitingRooms[code];
    delete roomDrawings[code];
    delete roomLocks[code];
    res.json({ meeting: updated });
  } catch (err) {
    res.status(500).json({ error: 'Không kết thúc được cuộc họp.' });
  }
});

app.delete('/api/meetings/:roomCode', requireManager, async (req, res) => {
  try {
    const code = sanitizeRoomId(req.params.roomCode);
    await db.deleteMeeting(code);
    io.to(code).emit('meeting-ended', { roomCode: code, message: 'Cuộc họp đã bị xóa.' });
    delete waitingRooms[code];
    delete roomDrawings[code];
    delete roomLocks[code];
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Không xóa được cuộc họp.' });
  }
});

// Công khai: Khách kiểm tra trạng thái phòng họp qua link mời (không lộ thông tin nhạy cảm)
app.get('/api/meetings/:roomCode/public', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const code = sanitizeRoomId(req.params.roomCode);
    const meeting = await db.findMeetingByCode(code);
    if (!meeting) {
      return res.json({ exists: false, roomCode: code });
    }
    res.json({
      exists: true,
      roomCode: meeting.room_code,
      title: meeting.title,
      scheduledAt: meeting.scheduled_at,
      durationMinutes: meeting.duration_minutes,
      status: meeting.status,
      requireApproval: meeting.require_approval,
      hostName: meeting.host_name
    });
  } catch (err) {
    res.status(500).json({ error: 'Lỗi kiểm tra cuộc họp.' });
  }
});

// ============================================================================
// SIGNALING SOCKET.IO + PHÒNG CHỜ DUYỆT (WAITING ROOM)
// ============================================================================
// rooms: { roomId: { socketId: { id, name, audio, video, screen, hand, isHost } } }
const rooms = {};
// waitingRooms: { roomId: { socketId: { id, name, audio, video, requestedAt } } }
const waitingRooms = {};
// roomDrawings: { roomId: { whiteboardOpen: boolean, lockedByHost: boolean, strokes: Array } }
const roomDrawings = {};
// roomLocks: { roomId: boolean }
const roomLocks = {};

const MAX_STROKES_PER_ROOM = 300;
const MAX_POINTS_PER_STROKE = 600;
const ALLOWED_DRAW_TOOLS = new Set(['pen', 'line', 'arrow', 'rect', 'laser', 'text']);
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

function getRoomDrawState(roomId) {
  if (!roomDrawings[roomId]) {
    roomDrawings[roomId] = { whiteboardOpen: false, lockedByHost: false, strokes: [] };
  }
  return roomDrawings[roomId];
}

function canSocketDraw(socket) {
  const roomId = socket.roomId;
  if (!roomId || !rooms[roomId] || !rooms[roomId][socket.id]) return false;
  if (roomDrawings[roomId]?.lockedByHost) return Boolean(socket.isHost);
  return true;
}

function sanitizeDrawPoint(pt) {
  if (!pt || typeof pt !== 'object') return null;
  const x = Number(pt.x);
  const y = Number(pt.y);
  if (!Number.isFinite(x) || !Number.isFinite(y)) return null;
  const clamp01 = (v) => Math.max(0, Math.min(1, v));
  const round4 = (v) => Math.round(v * 10000) / 10000;
  return { x: round4(clamp01(x)), y: round4(clamp01(y)) };
}

function sanitizeStrokeId(raw) {
  return String(raw || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48);
}

function isPeerInSameRoom(socket, targetId) {
  const roomId = socket.roomId;
  return Boolean(roomId && targetId && rooms[roomId] && rooms[roomId][targetId]);
}

function getHostsInRoom(roomId) {
  if (!rooms[roomId]) return [];
  return Object.values(rooms[roomId]).filter((u) => u.isHost).map((u) => u.id);
}

function notifyHostsWaitingList(roomId) {
  const hosts = getHostsInRoom(roomId);
  const list = waitingRooms[roomId] ? Object.values(waitingRooms[roomId]) : [];
  for (const hostSocketId of hosts) {
    io.to(hostSocketId).emit('waiting-list-updated', list);
  }
}

function admitSocketToRoom(socket, roomId, userData, isHost) {
  if (socket.roomId && rooms[socket.roomId]) {
    const prevRoom = socket.roomId;
    delete rooms[prevRoom][socket.id];
    socket.leave(prevRoom);
    if (Object.keys(rooms[prevRoom]).length === 0) {
      delete rooms[prevRoom];
      delete roomDrawings[prevRoom];
      delete roomLocks[prevRoom];
    }
    else socket.to(prevRoom).emit('user-left', socket.id);
  }

  // Xóa khỏi hàng đợi nếu có
  if (waitingRooms[roomId] && waitingRooms[roomId][socket.id]) {
    delete waitingRooms[roomId][socket.id];
    notifyHostsWaitingList(roomId);
  }

  socket.join(roomId);
  socket.roomId = roomId;
  socket.isHost = Boolean(isHost);

  if (!rooms[roomId]) rooms[roomId] = {};
  const existingUsers = { ...rooms[roomId] };

  rooms[roomId][socket.id] = {
    id: socket.id,
    name: sanitizeName(userData.name),
    audio: Boolean(userData.audio ?? true),
    video: Boolean(userData.video ?? true),
    screen: false,
    hand: false,
    isHost: Boolean(isHost)
  };

  socket.emit('admit-granted', {
    roomId,
    isHost: Boolean(isHost),
    existingUsers,
    roomLocked: Boolean(roomLocks[roomId])
  });
  socket.emit('existing-users', existingUsers);

  const drawState = roomDrawings[roomId];
  socket.emit('draw-sync', {
    whiteboardOpen: Boolean(drawState?.whiteboardOpen),
    lockedByHost: Boolean(drawState?.lockedByHost),
    strokes: Array.isArray(drawState?.strokes) ? drawState.strokes : []
  });

  socket.to(roomId).emit('user-joined', {
    socketId: socket.id,
    userData: rooms[roomId][socket.id]
  });

  if (isHost) {
    notifyHostsWaitingList(roomId);
  }
}

io.on('connection', (socket) => {
  console.log(`[Kết nối mới] Socket ID: ${socket.id}`);

  // Theo dõi trạng thái lịch họp (khi khách đang ở màn hình đếm ngược)
  socket.on('watch-meeting', (rawRoomId) => {
    const code = sanitizeRoomId(rawRoomId);
    if (code) socket.join(`watch:${code}`);
  });

  // 1. Khi người dùng xin tham gia phòng
  socket.on('join-room', async ({ roomId: rawRoomId, userData = {}, managerToken = '' } = {}) => {
    const roomId = sanitizeRoomId(rawRoomId);
    if (!roomId) return;

    const manager = verifyToken(managerToken);
    let meeting = null;
    try {
      meeting = await db.findMeetingByCode(roomId);
    } catch (e) {}

    // Nếu là cuộc họp đã lên lịch trong hệ thống
    if (meeting) {
      if (meeting.status === 'ended') {
        socket.emit('join-denied', { code: 'ended', message: 'Cuộc họp này đã kết thúc.' });
        return;
      }

      // Quản lý vào phòng -> tự động mở phòng luôn nếu đang ở trạng thái scheduled
      if (manager) {
        if (meeting.status === 'scheduled') {
          try {
            const updated = await db.updateMeetingStatus(roomId, 'open');
            io.to(`watch:${roomId}`).emit('meeting-status-changed', { roomCode: roomId, status: 'open', meeting: updated });
          } catch (e) {}
        }
        admitSocketToRoom(socket, roomId, { ...userData, name: userData.name || manager.displayName }, true);
        return;
      }

      // Khách vào trước khi quản lý mở phòng
      if (meeting.status === 'scheduled') {
        socket.join(`watch:${roomId}`);
        socket.emit('join-denied', {
          code: 'not-started',
          message: 'Cuộc họp chưa bắt đầu. Vui lòng chờ quản lý mở phòng.'
        });
        return;
      }

      if (roomLocks[roomId]) {
        socket.emit('join-denied', {
          code: 'locked',
          message: 'Chủ phòng đã khóa phòng họp, hiện không nhận thêm thành viên.'
        });
        return;
      }

      // Phòng đang mở & yêu cầu quản lý duyệt
      if (meeting.require_approval) {
        if (!waitingRooms[roomId]) waitingRooms[roomId] = {};
        socket.waitingRoomId = roomId;
        waitingRooms[roomId][socket.id] = {
          id: socket.id,
          name: sanitizeName(userData.name),
          audio: Boolean(userData.audio ?? true),
          video: Boolean(userData.video ?? true),
          requestedAt: new Date().toISOString()
        };
        socket.emit('waiting-for-approval', {
          roomId,
          title: meeting.title,
          hostName: meeting.host_name
        });
        notifyHostsWaitingList(roomId);
        return;
      }

      // Phòng mở & không yêu cầu duyệt
      admitSocketToRoom(socket, roomId, userData, false);
      return;
    }

    // Phòng tự do không qua lịch: nếu là quản lý thì làm host, khách vẫn vào bình thường
    if (!manager && roomLocks[roomId]) {
      socket.emit('join-denied', {
        code: 'locked',
        message: 'Chủ phòng đã khóa phòng họp, hiện không nhận thêm thành viên.'
      });
      return;
    }
    admitSocketToRoom(socket, roomId, userData, Boolean(manager));
  });

  // Quản lý duyệt hoặc từ chối khách trong phòng chờ
  socket.on('host-decide-waiting', ({ targetSocketId, approve } = {}) => {
    const roomId = socket.roomId;
    if (!roomId || !socket.isHost || !waitingRooms[roomId] || !waitingRooms[roomId][targetSocketId]) return;

    const guestInfo = waitingRooms[roomId][targetSocketId];
    const guestSocket = io.sockets.sockets.get(targetSocketId);
    delete waitingRooms[roomId][targetSocketId];
    notifyHostsWaitingList(roomId);

    if (!guestSocket) return;
    guestSocket.waitingRoomId = null;

    if (approve) {
      admitSocketToRoom(guestSocket, roomId, guestInfo, false);
    } else {
      guestSocket.emit('join-denied', {
        code: 'rejected',
        message: 'Quản lý đã từ chối yêu cầu tham gia cuộc họp.'
      });
    }
  });

  // Quản lý duyệt tất cả khách đang chờ
  socket.on('host-admit-all', () => {
    const roomId = socket.roomId;
    if (!roomId || !socket.isHost || !waitingRooms[roomId]) return;
    const entries = Object.entries(waitingRooms[roomId]);
    waitingRooms[roomId] = {};
    notifyHostsWaitingList(roomId);
    for (const [guestId, guestInfo] of entries) {
      const guestSocket = io.sockets.sockets.get(guestId);
      if (guestSocket) {
        guestSocket.waitingRoomId = null;
        admitSocketToRoom(guestSocket, roomId, guestInfo, false);
      }
    }
  });

  // Quản lý điều phối phòng: Tắt mic 1 người, Tắt mic tất cả, Mời rời phòng, Khóa/Mở phòng
  socket.on('host-mute-peer', ({ targetSocketId } = {}) => {
    if (!socket.isHost || !isPeerInSameRoom(socket, targetSocketId)) return;
    io.to(targetSocketId).emit('force-muted', {
      byName: rooms[socket.roomId][socket.id].name,
      all: false
    });
  });

  socket.on('host-mute-all', () => {
    const roomId = socket.roomId;
    if (!socket.isHost || !roomId || !rooms[roomId]?.[socket.id]) return;
    socket.to(roomId).emit('force-muted', {
      byName: rooms[roomId][socket.id].name,
      all: true
    });
  });

  socket.on('host-kick-peer', ({ targetSocketId } = {}) => {
    if (!socket.isHost || !isPeerInSameRoom(socket, targetSocketId) || targetSocketId === socket.id) return;
    const roomId = socket.roomId;
    const wasSharing = Boolean(rooms[roomId][targetSocketId]?.screen);
    const targetSocket = io.sockets.sockets.get(targetSocketId);

    io.to(targetSocketId).emit('kicked-from-room', {
      byName: rooms[roomId][socket.id].name,
      message: 'Chủ phòng đã mời bạn rời khỏi cuộc họp.'
    });

    delete rooms[roomId][targetSocketId];
    if (targetSocket) {
      targetSocket.leave(roomId);
      targetSocket.roomId = null;
      targetSocket.isHost = false;
    }

    io.to(roomId).emit('user-left', targetSocketId);
    if (wasSharing && roomDrawings[roomId] && !roomDrawings[roomId].whiteboardOpen) {
      roomDrawings[roomId].strokes = [];
      io.to(roomId).emit('draw-clear', { silent: true });
    }
  });

  socket.on('host-lock-room', ({ locked } = {}) => {
    const roomId = socket.roomId;
    if (!socket.isHost || !roomId || !rooms[roomId]?.[socket.id]) return;
    roomLocks[roomId] = Boolean(locked);
    io.to(roomId).emit('room-lock-changed', {
      locked: roomLocks[roomId],
      byName: rooms[roomId][socket.id].name
    });
  });

  // 2. Chuyển tiếp tín hiệu WebRTC (chỉ trong cùng phòng đã được duyệt vào)
  socket.on('webrtc-offer', ({ targetId, sdp } = {}) => {
    if (!sdp || !isPeerInSameRoom(socket, targetId)) return;
    io.to(targetId).emit('webrtc-offer', { senderId: socket.id, sdp });
  });

  socket.on('webrtc-answer', ({ targetId, sdp } = {}) => {
    if (!sdp || !isPeerInSameRoom(socket, targetId)) return;
    io.to(targetId).emit('webrtc-answer', { senderId: socket.id, sdp });
  });

  socket.on('webrtc-ice-candidate', ({ targetId, candidate } = {}) => {
    if (!candidate || !isPeerInSameRoom(socket, targetId)) return;
    io.to(targetId).emit('webrtc-ice-candidate', { senderId: socket.id, candidate });
  });

  // 3. Đồng bộ trạng thái
  socket.on('update-state', (partialState) => {
    const roomId = socket.roomId;
    if (!roomId || !rooms[roomId] || !rooms[roomId][socket.id]) return;
    if (!partialState || typeof partialState !== 'object') return;
    const cleanState = {};
    for (const key of ['audio', 'video', 'screen', 'hand']) {
      if (typeof partialState[key] === 'boolean') cleanState[key] = partialState[key];
    }
    if (Object.keys(cleanState).length === 0) return;
    const prevScreen = Boolean(rooms[roomId][socket.id].screen);
    rooms[roomId][socket.id] = { ...rooms[roomId][socket.id], ...cleanState };
    socket.to(roomId).emit('user-state-updated', { socketId: socket.id, state: cleanState });

    if (cleanState.screen === true && !prevScreen) {
      if (roomDrawings[roomId]) {
        roomDrawings[roomId].whiteboardOpen = false;
        roomDrawings[roomId].strokes = [];
      }
      io.to(roomId).emit('draw-whiteboard', { open: false, silent: true });
      io.to(roomId).emit('draw-clear', { silent: true });
    } else if (cleanState.screen === false && prevScreen) {
      if (roomDrawings[roomId] && !roomDrawings[roomId].whiteboardOpen) {
        roomDrawings[roomId].strokes = [];
        io.to(roomId).emit('draw-clear', { silent: true });
      }
    }
  });

  // 4. Chat
  socket.on('chat-message', (messageData) => {
    const roomId = socket.roomId;
    if (!roomId || !messageData || typeof messageData !== 'object') return;
    const senderName = rooms[roomId]?.[socket.id]?.name || sanitizeName(messageData.senderName);
    const payload = {
      senderId: socket.id,
      senderName,
      time: String(messageData.time || '').slice(0, 10)
    };
    if (typeof messageData.text === 'string' && messageData.text.trim()) {
      payload.text = messageData.text.slice(0, 2000);
    }
    if (typeof messageData.image === 'string' && messageData.image.startsWith('data:image/')) {
      payload.image = messageData.image;
    }
    if (!payload.text && !payload.image) return;
    io.to(roomId).emit('chat-message', payload);
  });

  // 5. Cảm xúc
  socket.on('send-reaction', (emoji) => {
    const roomId = socket.roomId;
    if (!roomId || typeof emoji !== 'string') return;
    const cleanEmoji = emoji.trim().slice(0, 8);
    if (!cleanEmoji) return;
    io.to(roomId).emit('receive-reaction', { senderId: socket.id, emoji: cleanEmoji });
  });

  // 5b. Vẽ cộng tác / Bảng trắng chung (Annotation & Shared Whiteboard)
  socket.on('draw-start', (data = {}) => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    const strokeId = sanitizeStrokeId(data.strokeId);
    const tool = ALLOWED_DRAW_TOOLS.has(data.tool) ? data.tool : 'pen';
    const color = HEX_COLOR_RE.test(data.color) ? data.color : '#ef4444';
    const size = Math.max(1, Math.min(20, Number(data.size) || 4));
    const pt = sanitizeDrawPoint(data.point);
    if (!strokeId || !pt) return;

    const stroke = {
      strokeId,
      authorId: socket.id,
      authorName: rooms[roomId][socket.id].name,
      tool,
      color,
      size,
      points: [pt]
    };
    if (tool === 'text') {
      const cleanText = String(data.text || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 120);
      if (!cleanText) return;
      stroke.text = cleanText;
    }

    if (tool !== 'laser') {
      const drawState = getRoomDrawState(roomId);
      drawState.strokes.push(stroke);
      if (drawState.strokes.length > MAX_STROKES_PER_ROOM) {
        drawState.strokes.shift();
      }
    }

    socket.to(roomId).emit('draw-start', stroke);
  });

  socket.on('draw-move', (data = {}) => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    const strokeId = sanitizeStrokeId(data.strokeId);
    if (!strokeId || !Array.isArray(data.points)) return;

    const cleanPoints = [];
    for (const rawPt of data.points.slice(0, 60)) {
      const pt = sanitizeDrawPoint(rawPt);
      if (pt) cleanPoints.push(pt);
    }
    if (cleanPoints.length === 0) return;

    const drawState = roomDrawings[roomId];
    const stored = drawState?.strokes.find((s) => s.strokeId === strokeId && s.authorId === socket.id);
    if (stored) {
      if (stored.tool === 'pen') {
        for (const pt of cleanPoints) {
          if (stored.points.length >= MAX_POINTS_PER_STROKE) break;
          stored.points.push(pt);
        }
      } else {
        stored.points = [stored.points[0], cleanPoints[cleanPoints.length - 1]];
      }
    }

    socket.to(roomId).emit('draw-move', {
      strokeId,
      authorId: socket.id,
      authorName: rooms[roomId][socket.id].name,
      tool: ALLOWED_DRAW_TOOLS.has(data.tool) ? data.tool : (stored?.tool || 'pen'),
      points: cleanPoints
    });
  });

  socket.on('draw-end', (data = {}) => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    const strokeId = sanitizeStrokeId(data.strokeId);
    if (!strokeId) return;

    const endPoint = sanitizeDrawPoint(data.endPoint);
    const drawState = roomDrawings[roomId];
    const stored = drawState?.strokes.find((s) => s.strokeId === strokeId && s.authorId === socket.id);
    if (stored && endPoint) {
      if (stored.tool === 'pen') {
        if (stored.points.length < MAX_POINTS_PER_STROKE) stored.points.push(endPoint);
      } else {
        stored.points = [stored.points[0], endPoint];
      }
    }

    socket.to(roomId).emit('draw-end', { strokeId, authorId: socket.id, endPoint });
  });

  socket.on('draw-undo', ({ strokeId } = {}) => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    const drawState = roomDrawings[roomId];
    if (!drawState || !drawState.strokes.length) return;

    const wantedId = sanitizeStrokeId(strokeId);
    let idx = -1;
    for (let i = drawState.strokes.length - 1; i >= 0; i--) {
      const s = drawState.strokes[i];
      if (s.authorId === socket.id && (!wantedId || s.strokeId === wantedId)) {
        idx = i;
        break;
      }
    }
    if (idx === -1) return;
    const [removed] = drawState.strokes.splice(idx, 1);
    io.to(roomId).emit('draw-undo', { strokeId: removed.strokeId, authorId: socket.id });
  });

  socket.on('draw-update', (data = {}) => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    const strokeId = sanitizeStrokeId(data.strokeId);
    const drawState = roomDrawings[roomId];
    const stored = drawState?.strokes.find((s) => s.strokeId === strokeId && s.tool === 'text');
    if (!stored) return;

    if (data.point) {
      const pt = sanitizeDrawPoint(data.point);
      if (pt) stored.points = [pt];
    }
    if (typeof data.text === 'string') {
      const cleanText = data.text.replace(/[\u0000-\u001f]/g, '').trim().slice(0, 120);
      if (cleanText) stored.text = cleanText;
    }
    if (HEX_COLOR_RE.test(data.color)) {
      stored.color = data.color;
    }
    if (data.size !== undefined) {
      stored.size = Math.max(1, Math.min(20, Number(data.size) || stored.size));
    }

    socket.to(roomId).emit('draw-update', {
      strokeId,
      point: stored.points[0],
      text: stored.text,
      color: stored.color,
      size: stored.size
    });
  });

  socket.on('draw-delete', ({ strokeId } = {}) => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    const drawState = roomDrawings[roomId];
    if (!drawState || !drawState.strokes.length) return;
    const wantedId = sanitizeStrokeId(strokeId);
    const idx = drawState.strokes.findIndex((s) => s.strokeId === wantedId);
    if (idx === -1) return;
    const [removed] = drawState.strokes.splice(idx, 1);
    io.to(roomId).emit('draw-undo', { strokeId: removed.strokeId, authorId: socket.id });
  });

  socket.on('draw-clear', () => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    getRoomDrawState(roomId).strokes = [];
    io.to(roomId).emit('draw-clear', {
      clearedBy: rooms[roomId][socket.id].name,
      authorId: socket.id,
      silent: false
    });
  });

  socket.on('draw-whiteboard', ({ open } = {}) => {
    if (!canSocketDraw(socket)) return;
    const roomId = socket.roomId;
    const drawState = getRoomDrawState(roomId);
    drawState.whiteboardOpen = Boolean(open);
    if (!drawState.whiteboardOpen) drawState.strokes = [];
    io.to(roomId).emit('draw-whiteboard', {
      open: drawState.whiteboardOpen,
      byName: rooms[roomId][socket.id].name,
      silent: false
    });
  });

  socket.on('draw-lock', ({ locked } = {}) => {
    const roomId = socket.roomId;
    if (!roomId || !socket.isHost || !rooms[roomId]?.[socket.id]) return;
    const drawState = getRoomDrawState(roomId);
    drawState.lockedByHost = Boolean(locked);
    io.to(roomId).emit('draw-lock', {
      locked: drawState.lockedByHost,
      byName: rooms[roomId][socket.id].name
    });
  });

  // 6. Rời phòng / ngắt kết nối
  socket.on('disconnect', () => {
    if (socket.waitingRoomId && waitingRooms[socket.waitingRoomId]) {
      const wr = socket.waitingRoomId;
      delete waitingRooms[wr][socket.id];
      notifyHostsWaitingList(wr);
    }
    const roomId = socket.roomId;
    if (roomId && rooms[roomId]) {
      const wasSharing = Boolean(rooms[roomId][socket.id]?.screen);
      delete rooms[roomId][socket.id];
      if (Object.keys(rooms[roomId]).length === 0) {
        delete rooms[roomId];
        delete roomDrawings[roomId];
        delete roomLocks[roomId];
      } else {
        socket.to(roomId).emit('user-left', socket.id);
        if (wasSharing && roomDrawings[roomId] && !roomDrawings[roomId].whiteboardOpen) {
          roomDrawings[roomId].strokes = [];
          io.to(roomId).emit('draw-clear', { silent: true });
        }
      }
    }
    console.log(`[Ngắt kết nối] Socket ID: ${socket.id}`);
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  const hasCf = Boolean(process.env.CF_TURN_KEY_ID && process.env.CF_TURN_API_TOKEN);
  const hasMetered = Boolean(process.env.METERED_DOMAIN && process.env.METERED_API_KEY);
  const hasStatic = Boolean(process.env.TURN_USER && process.env.TURN_PASS);
  const turnMode = hasCf ? 'Cloudflare TURN (1 TB/tháng)' : (hasMetered ? 'Metered Dynamic API' : (hasStatic ? 'Static ENV' : 'STUN only'));
  console.log(`Server VietMeet đang chạy tại: http://localhost:${PORT}`);
  console.log(`[TURN] ${turnMode} | [DB] ${USE_SUPABASE ? 'Supabase' : 'Memory (local)'} | [Admin] ${ADMIN_USERNAME}`);
});
