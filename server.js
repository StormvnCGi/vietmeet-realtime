const express = require('express');
const http = require('http');
const https = require('https');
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
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  },
  maxHttpBufferSize: 1e6, // 1 MB (phù hợp với nén ảnh chat bên client)
  pingInterval: 10000,
  pingTimeout: 25000
});

// Phục vụ các file tĩnh trong thư mục public
app.use(express.static(path.join(__dirname, 'public')));

// ============================================================================
// CẤU HÌNH STUN / TURN AN TOÀN QUA BIẾN MÔI TRƯỜNG (KHÔNG LỘ KEY TRÊN CLIENT)
// ============================================================================
const DEFAULT_STUN_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' }
];

// Cache ngắn cho API TURN động để giảm số lần gọi ra ngoài
let cfTurnCache = { expiresAt: 0, iceServers: null };
let meteredCache = { expiresAt: 0, iceServers: null };

function requestJson(url, { method = 'GET', headers = {}, body = null, timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const payload = body ? JSON.stringify(body) : null;
    const reqHeaders = { ...headers };
    if (payload) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = https.request({
      hostname: u.hostname,
      port: u.port || 443,
      path: u.pathname + u.search,
      method,
      headers: reqHeaders,
      timeout: timeoutMs
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error(`HTTP ${res.statusCode}: ${data.slice(0, 120)}`));
        }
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

async function getIceConfig() {
  // Cách 1 (Khuyên dùng nhất): Cloudflare Realtime TURN (miễn phí 1.000 GB/tháng)
  // Đặt CF_TURN_KEY_ID và CF_TURN_API_TOKEN trong biến môi trường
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
        body: { ttl: 86400 } // credential sống 24 giờ, server cache 1 giờ
      });
      const cfServers = Array.isArray(result?.iceServers)
        ? result.iceServers
        : (result?.iceServers ? [result.iceServers] : []);
      if (cfServers.length > 0) {
        const merged = [...DEFAULT_STUN_SERVERS, ...cfServers];
        cfTurnCache = { expiresAt: Date.now() + 60 * 60 * 1000, iceServers: merged };
        return { iceServers: merged, turnConfigured: true, source: 'cloudflare-turn' };
      }
    } catch (err) {
      console.error('[TURN] Lỗi gọi Cloudflare TURN API:', err.message);
    }
  }

  // Cách 2: Metered Dynamic TURN API
  // Đặt METERED_DOMAIN (vd: myapp.metered.live) và METERED_API_KEY trong biến môi trường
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

  // Cách 3: Static TURN credentials (Metered / Twilio / Coturn tự host)
  const turnUser = (process.env.TURN_USER || '').trim();
  const turnPass = (process.env.TURN_PASS || '').trim();
  if (turnUser && turnPass) {
    const customUrls = (process.env.TURN_URLS || '')
      .split(',')
      .map((u) => u.trim())
      .filter(Boolean);

    const turnUrls = customUrls.length > 0 ? customUrls : [
      'turn:global.relay.metered.ca:80',
      'turn:global.relay.metered.ca:80?transport=tcp',
      'turn:global.relay.metered.ca:443',
      'turns:global.relay.metered.ca:443?transport=tcp'
    ];

    const iceServers = [
      ...DEFAULT_STUN_SERVERS,
      ...turnUrls.map((urls) => ({ urls, username: turnUser, credential: turnPass }))
    ];
    return { iceServers, turnConfigured: true, source: 'static-env' };
  }

  // Fallback: Chỉ có STUN (chỉ ổn định khi cùng mạng hoặc NAT nhẹ)
  return { iceServers: DEFAULT_STUN_SERVERS, turnConfigured: false, source: 'stun-only' };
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
    rooms: Object.keys(rooms).length,
    uptimeSec: Math.round(process.uptime())
  });
});

// ============================================================================
// SIGNALING SOCKET.IO
// ============================================================================
// Lưu trữ thông tin các phòng họp: { roomId: { socketId: { id, name, audio, video, screen, hand } } }
const rooms = {};

function sanitizeRoomId(raw) {
  return String(raw || '').trim().slice(0, 64);
}

function sanitizeName(raw) {
  return String(raw || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 30) || 'Khách';
}

function isPeerInSameRoom(socket, targetId) {
  const roomId = socket.roomId;
  return Boolean(roomId && targetId && rooms[roomId] && rooms[roomId][targetId]);
}

io.on('connection', (socket) => {
  console.log(`[Kết nối mới] Socket ID: ${socket.id}`);

  // 1. Khi người dùng tham gia phòng
  socket.on('join-room', ({ roomId: rawRoomId, userData = {} } = {}) => {
    const roomId = sanitizeRoomId(rawRoomId);
    if (!roomId) return;

    // Nếu socket đang ở phòng cũ thì rời khỏi phòng cũ trước
    if (socket.roomId && rooms[socket.roomId]) {
      const prevRoom = socket.roomId;
      delete rooms[prevRoom][socket.id];
      socket.leave(prevRoom);
      if (Object.keys(rooms[prevRoom]).length === 0) delete rooms[prevRoom];
      else socket.to(prevRoom).emit('user-left', socket.id);
    }

    socket.join(roomId);
    socket.roomId = roomId;

    if (!rooms[roomId]) {
      rooms[roomId] = {};
    }

    // Gửi danh sách những người đã có mặt trong phòng cho người mới vào
    const existingUsers = { ...rooms[roomId] };
    socket.emit('existing-users', existingUsers);

    // Lưu người mới vào danh sách phòng
    rooms[roomId][socket.id] = {
      id: socket.id,
      name: sanitizeName(userData.name),
      audio: Boolean(userData.audio ?? true),
      video: Boolean(userData.video ?? true),
      screen: false,
      hand: false
    };

    // Thông báo cho các thành viên cũ biết có người mới vào
    socket.to(roomId).emit('user-joined', {
      socketId: socket.id,
      userData: rooms[roomId][socket.id]
    });
  });

  // 2. Chuyển tiếp tín hiệu WebRTC (chỉ cho phép chuyển tiếp trong cùng phòng)
  socket.on('webrtc-offer', ({ targetId, sdp } = {}) => {
    if (!sdp || !isPeerInSameRoom(socket, targetId)) return;
    io.to(targetId).emit('webrtc-offer', {
      senderId: socket.id,
      sdp
    });
  });

  socket.on('webrtc-answer', ({ targetId, sdp } = {}) => {
    if (!sdp || !isPeerInSameRoom(socket, targetId)) return;
    io.to(targetId).emit('webrtc-answer', {
      senderId: socket.id,
      sdp
    });
  });

  socket.on('webrtc-ice-candidate', ({ targetId, candidate } = {}) => {
    if (!candidate || !isPeerInSameRoom(socket, targetId)) return;
    io.to(targetId).emit('webrtc-ice-candidate', {
      senderId: socket.id,
      candidate
    });
  });

  // 3. Đồng bộ trạng thái (Mic, Cam, Chia sẻ màn hình, Giơ tay)
  socket.on('update-state', (partialState) => {
    const roomId = socket.roomId;
    if (!roomId || !rooms[roomId] || !rooms[roomId][socket.id]) return;
    if (!partialState || typeof partialState !== 'object') return;

    const cleanState = {};
    for (const key of ['audio', 'video', 'screen', 'hand']) {
      if (typeof partialState[key] === 'boolean') {
        cleanState[key] = partialState[key];
      }
    }
    if (Object.keys(cleanState).length === 0) return;

    rooms[roomId][socket.id] = {
      ...rooms[roomId][socket.id],
      ...cleanState
    };
    socket.to(roomId).emit('user-state-updated', {
      socketId: socket.id,
      state: cleanState
    });
  });

  // 4. Tin nhắn Chat thời gian thực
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

  // 5. Thả cảm xúc bay lên màn hình
  socket.on('send-reaction', (emoji) => {
    const roomId = socket.roomId;
    if (!roomId || typeof emoji !== 'string') return;
    const cleanEmoji = emoji.trim().slice(0, 8);
    if (!cleanEmoji) return;
    io.to(roomId).emit('receive-reaction', {
      senderId: socket.id,
      emoji: cleanEmoji
    });
  });

  // 6. Khi người dùng rời phòng hoặc ngắt kết nối
  socket.on('disconnect', () => {
    const roomId = socket.roomId;
    if (roomId && rooms[roomId]) {
      delete rooms[roomId][socket.id];
      if (Object.keys(rooms[roomId]).length === 0) {
        delete rooms[roomId];
      } else {
        socket.to(roomId).emit('user-left', socket.id);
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
  const turnMode = hasCf ? 'Cloudflare TURN (1 TB/tháng)' : (hasMetered ? 'Metered Dynamic API' : (hasStatic ? 'Static ENV' : 'Chưa cấu hình (chỉ dùng STUN)'));
  console.log(`Server VietMeet đang chạy tại: http://localhost:${PORT}`);
  console.log(`[TURN] Trạng thái: ${turnMode}`);
});
