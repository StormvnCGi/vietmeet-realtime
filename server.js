const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
});

// Phục vụ các file tĩnh trong thư mục public
app.use(express.static(path.join(__dirname, 'public')));

// Lưu trữ thông tin các phòng họp: { roomId: { socketId: { name, audio, video, screen, hand } } }
const rooms = {};

io.on('connection', (socket) => {
  console.log(`[Kết nối mới] Socket ID: ${socket.id}`);

  // 1. Khi người dùng tham gia phòng
  socket.on('join-room', ({ roomId, userData }) => {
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
      name: userData.name || 'Khách',
      audio: userData.audio ?? true,
      video: userData.video ?? true,
      screen: false,
      hand: false
    };

    // Thông báo cho các thành viên cũ biết có người mới vào
    socket.to(roomId).emit('user-joined', {
      socketId: socket.id,
      userData: rooms[roomId][socket.id]
    });
  });

  // 2. Chuyển tiếp tín hiệu WebRTC (Offer, Answer, ICE Candidate)
  socket.on('webrtc-offer', ({ targetId, sdp }) => {
    io.to(targetId).emit('webrtc-offer', {
      senderId: socket.id,
      sdp
    });
  });

  socket.on('webrtc-answer', ({ targetId, sdp }) => {
    io.to(targetId).emit('webrtc-answer', {
      senderId: socket.id,
      sdp
    });
  });

  socket.on('webrtc-ice-candidate', ({ targetId, candidate }) => {
    io.to(targetId).emit('webrtc-ice-candidate', {
      senderId: socket.id,
      candidate
    });
  });

  // 3. Đồng bộ trạng thái (Mic, Cam, Chia sẻ màn hình, Giơ tay)
  socket.on('update-state', (partialState) => {
    const roomId = socket.roomId;
    if (roomId && rooms[roomId] && rooms[roomId][socket.id]) {
      rooms[roomId][socket.id] = {
        ...rooms[roomId][socket.id],
        ...partialState
      };
      socket.to(roomId).emit('user-state-updated', {
        socketId: socket.id,
        state: partialState
      });
    }
  });

  // 4. Tin nhắn Chat thời gian thực
  socket.on('chat-message', (messageData) => {
    const roomId = socket.roomId;
    if (roomId) {
      io.to(roomId).emit('chat-message', {
        senderId: socket.id,
        ...messageData
      });
    }
  });

  // 5. Thả cảm xúc bay lên màn hình
  socket.on('send-reaction', (emoji) => {
    const roomId = socket.roomId;
    if (roomId) {
      io.to(roomId).emit('receive-reaction', {
        senderId: socket.id,
        emoji
      });
    }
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
  console.log(`Server VietMeet đang chạy tại: http://localhost:${PORT}`);
});