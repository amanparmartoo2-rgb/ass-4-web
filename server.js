require('dotenv').config();
const express = require('express');
const http = require('http');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const EventEmitter = require('events');

const app = express();
app.use(express.json());
app.use(express.static('public'));
const server = http.createServer(app);
const io = new Server(server);

// ---------- EventEmitter ----------
const events = new EventEmitter();
events.on('userRegistered', (u) => console.log(`[EVENT] New user registered: ${u.username}`));
events.on('userLoggedIn', (u) => console.log(`[EVENT] User logged in: ${u.username}`));
events.on('noteCreated', (n) => console.log(`[EVENT] Note created: ${n.title}`));

// ---------- "Database" ----------
const users = [];
const notes = [];
const newId = () => crypto.randomBytes(12).toString('hex'); // looks like a MongoDB _id

// ---------- Read token from header OR cookie ----------
function getToken(headers) {
  const h = headers.authorization;
  if (h && h.startsWith('Bearer ')) return h.split(' ')[1];
  const m = (headers.cookie || '').match(/(?:^|;\s*)token=([^;]+)/);
  return m ? m[1] : null;
}

// ---------- Middleware ----------
function auth(req, res, next) {
  const token = getToken(req.headers);
  if (!token) return res.status(403).json({ message: 'No token provided' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ message: 'Invalid or expired token' });
  }
}

function requireRole(role) {
  return (req, res, next) =>
    req.user.role === role ? next() : res.status(403).json({ message: 'Forbidden: insufficient role' });
}

// ---------- Signup / Login ----------
app.post('/api/signup', async (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password) return res.status(400).json({ message: 'username and password required' });
  if (users.find((u) => u.username === username))
    return res.status(409).json({ message: 'User already exists' });

  const hashed = await bcrypt.hash(password, 10);
  const user = { _id: newId(), username, password: hashed, role: role === 'admin' ? 'admin' : 'user' };
  users.push(user);
  events.emit('userRegistered', user);
  res.status(201).json({ message: 'Signup successful', user: { _id: user._id, username, role: user.role } });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.find((u) => u.username === username);
  if (!user || !(await bcrypt.compare(password, user.password)))
    return res.status(401).json({ message: 'Invalid credentials' });

  const token = jwt.sign(
    { id: user._id, username: user.username, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: '1h' }
  );
  res.setHeader('Set-Cookie', `token=${token}; HttpOnly; Path=/`); // cookie, like the sample
  events.emit('userLoggedIn', user);
  res.json({ message: 'Login successful', token });
});

// ---------- Protected + RBAC ----------
app.get('/api/profile', auth, (req, res) => res.json({ message: 'Protected route', user: req.user }));
app.get('/api/admin/users', auth, requireRole('admin'), (req, res) =>
  res.json(users.map(({ password, ...u }) => u))
);

// ---------- Notes CRUD ----------
app.post('/api/notes', auth, (req, res) => {
  const { title, content } = req.body;
  if (!title) return res.status(400).json({ message: 'title required' });
  const now = new Date().toISOString();
  const note = { _id: newId(), title, content: content || '', owner: req.user.id, createdAt: now, updatedAt: now };
  notes.push(note);
  events.emit('noteCreated', note);
  res.status(201).json(note);
});

app.get('/api/notes', auth, (req, res) => res.json(notes.filter((n) => n.owner === req.user.id)));

app.put('/api/notes/:id', auth, (req, res) => {
  const note = notes.find((n) => n._id === req.params.id && n.owner === req.user.id);
  if (!note) return res.status(404).json({ message: 'Note not found' });
  note.title = req.body.title ?? note.title;
  note.content = req.body.content ?? note.content;
  note.updatedAt = new Date().toISOString();
  res.json(note);
});

app.delete('/api/notes/:id', auth, (req, res) => {
  const i = notes.findIndex((n) => n._id === req.params.id && n.owner === req.user.id);
  if (i === -1) return res.status(404).json({ message: 'Note not found' });
  notes.splice(i, 1);
  res.json({ message: 'Note deleted' });
});

// ---------- Socket.IO (JWT-protected, room "general") ----------
io.use((socket, next) => {
  try {
    socket.user = jwt.verify(socket.handshake.auth.token, process.env.JWT_SECRET);
    next();
  } catch {
    next(new Error('Authentication error'));
  }
});

io.on('connection', (socket) => {
  console.log(`User connected: ${socket.id}`);
  socket.join('general');
  console.log(`${socket.id} joined room general`);
  io.to('general').emit('system', `${socket.user.username} joined the chat`);

  socket.on('chat message', (msg) => {
    console.log(`[general] ${socket.user.username}: ${msg}`);
    io.to('general').emit('chat message', { user: socket.user.username, message: msg });
  });

  socket.on('disconnect', () => {
    console.log(`User disconnected: ${socket.id}`);
    io.to('general').emit('system', `${socket.user.username} left the chat`);
  });
});

server.listen(process.env.PORT, () =>
  console.log(`[server] listening on http://localhost:${process.env.PORT}`)
);