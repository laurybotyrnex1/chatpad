const express = require('express');
const http = require('http');
const path = require('path');
const session = require('express-session');
const sqlite3 = require('sqlite3').verbose();
const multer = require('multer');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const fs = require('fs');

const app = express();
const server = http.createServer(app);
const io = require('socket.io')(server);
const PORT = process.env.PORT || 3000;

app.use(session({ secret:'chatpad-full-secret', resave:false, saveUninitialized:true, cookie:{maxAge:86400000} }));
app.use(express.json()); app.use(express.urlencoded({extended:true}));
app.use('/uploads', express.static(path.join(__dirname,'uploads')));
app.use(express.static(path.join(__dirname,'public')));

const dbFile = path.join(__dirname,'chatpad.db');
const db = new sqlite3.Database(dbFile);
db.serialize(()=>{
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, username TEXT UNIQUE, displayname TEXT, password_hash TEXT,
    email TEXT, avatar TEXT, settings TEXT
  )`);
  db.run("CREATE TABLE IF NOT EXISTS friend_requests (id TEXT PRIMARY KEY, from_id TEXT, to_id TEXT, status TEXT DEFAULT 'pending')");
  db.run("CREATE TABLE IF NOT EXISTS friendships (id TEXT PRIMARY KEY, user_a TEXT, user_b TEXT)");
  db.run("CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, from_id TEXT, to_id TEXT, content TEXT, type TEXT, created_at INTEGER)");
  db.run("CREATE TABLE IF NOT EXISTS groups (id TEXT PRIMARY KEY, name TEXT, owner_id TEXT)");
  db.run("CREATE TABLE IF NOT EXISTS group_members (id TEXT PRIMARY KEY, group_id TEXT, user_id TEXT)");
  db.run("CREATE TABLE IF NOT EXISTS group_messages (id TEXT PRIMARY KEY, group_id TEXT, from_id TEXT, content TEXT, type TEXT, created_at INTEGER)");
  db.run("CREATE TABLE IF NOT EXISTS message_reactions (id TEXT PRIMARY KEY, message_id TEXT, user_id TEXT, reaction TEXT, created_at INTEGER)");

});

const storage = multer.diskStorage({
  destination: (req,file,cb)=> cb(null, path.join(__dirname,'uploads')),
  filename: (req,file,cb)=> cb(null, Date.now() + '-' + file.originalname.replace(/[^a-zA-Z0-9.\-_.]/g,'_'))
});
const upload = multer({ storage });

function defaultSettings(){ return { theme: 'dark', textSize: 'medium', audio: { mic: null, speaker: null, micVolume: 1, speakerVolume: 1 } }; }

// Auth endpoints (register/login/logout/me) - same as before
app.post('/api/register', async (req,res) => {
  const username = (req.body.username||'').trim();
  const password = (req.body.password||'').trim();
  const email = (req.body.email||'').trim() || null;
  if(!username || !password) return res.status(400).json({ error:'username & password required' });
  const id = uuidv4();
  const hash = await bcrypt.hash(password, 10);
  const s = JSON.stringify(defaultSettings());
  db.run("INSERT INTO users (id, username, displayname, password_hash, email, avatar, settings) VALUES (?, ?, ?, ?, ?, ?, ?)",
    [id, username, username, hash, email, null, s], function(err){
      if(err) return res.status(400).json({ error: 'username taken' });
      req.session.userId = id; req.session.username = username;
      res.json({ id, username });
  });
});

app.post('/api/login', (req,res) => {
  const username = (req.body.username||'').trim();
  const password = (req.body.password||'').trim();
  if(!username || !password) return res.status(400).json({ error:'username & password required' });
  db.get("SELECT id, username, password_hash FROM users WHERE username = ?", [username], async (err,row) => {
    if(err || !row) return res.status(404).json({ error:'user not found' });
    const ok = await bcrypt.compare(password, row.password_hash);
    if(!ok) return res.status(401).json({ error:'invalid password' });
    req.session.userId = row.id; req.session.username = row.username;
    res.json({ id: row.id, username: row.username });
  });
});

app.post('/api/logout', (req,res) => { req.session.destroy(()=>res.json({ ok:true })); });

app.get('/api/me', (req,res) => {
  if(!req.session.userId) return res.json({ loggedIn: false });
  db.get("SELECT id, username, displayname, email, avatar, settings FROM users WHERE id = ?", [req.session.userId], (err,row) => {
    if(!row) return res.json({ loggedIn: false });
    row.settings = row.settings ? JSON.parse(row.settings) : defaultSettings();
    res.json(Object.assign({ loggedIn: true }, row));
  });
});

// FRIEND REQUESTS
app.post('/api/friend/request', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const toUsername = req.body.toUsername;
  if(!toUsername) return res.status(400).json({ error:'toUsername required' });
  db.get("SELECT id FROM users WHERE username = ?", [toUsername], (err,row) => {
    if(err || !row) return res.status(404).json({ error:'User not found' });
    const toId = row.id;
    db.get("SELECT id FROM friendships WHERE (user_a = ? AND user_b = ?) OR (user_a = ? AND user_b = ?)", [req.session.userId, toId, toId, req.session.userId], (e,f) => {
      if(f) return res.status(400).json({ error:'Already friends' });
      db.get("SELECT id FROM friend_requests WHERE from_id = ? AND to_id = ? AND status = 'pending'", [req.session.userId, toId], (ee,fr) => {
        if(fr) return res.status(400).json({ error:'Request already sent' });
        const id = uuidv4();
        db.run("INSERT INTO friend_requests (id, from_id, to_id, status) VALUES (?, ?, ?, 'pending')", [id, req.session.userId, toId], (err2) => {
          if(err2) return res.status(500).json({ error:'DB error' });
          res.json({ ok:true, requestId: id });
        });
      });
    });
  });
});

app.get('/api/friend/requests', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  db.all("SELECT fr.id, fr.from_id, u.username as from_username FROM friend_requests fr JOIN users u ON u.id = fr.from_id WHERE fr.to_id = ? AND fr.status = 'pending'", [req.session.userId], (err,rows) => {
    if(err) return res.status(500).json({ error:'DB error' });
    res.json(rows || []);
  });
});

app.post('/api/friend/accept', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const requestId = req.body.requestId;
  if(!requestId) return res.status(400).json({ error:'requestId required' });
  db.get("SELECT * FROM friend_requests WHERE id = ? AND to_id = ? AND status = 'pending'", [requestId, req.session.userId], (err,row) => {
    if(err || !row) return res.status(404).json({ error:'Request not found' });
    const fid = uuidv4();
    db.run("INSERT INTO friendships (id, user_a, user_b) VALUES (?, ?, ?)", [fid, row.from_id, row.to_id], (e) => {
      db.run("UPDATE friend_requests SET status = 'accepted' WHERE id = ?", [requestId], () => res.json({ ok:true }));
    });
  });
});

app.get('/api/friends', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  db.all("SELECT u.id, u.username, u.displayname, u.avatar FROM friendships f JOIN users u ON (u.id = f.user_a OR u.id = f.user_b) WHERE (f.user_a = ? OR f.user_b = ?) AND u.id != ?", [req.session.userId, req.session.userId, req.session.userId], (err,rows) => {
    if(err) return res.status(500).json({ error:'DB error' });
    res.json(rows || []);
  });
});

// PROFILE & SETTINGS (same as before)
app.get('/api/profile/:username', (req,res) => {
  const username = req.params.username;
  db.get("SELECT id, username, displayname, email, avatar, settings FROM users WHERE username = ?", [username], (err,row) => {
    if(!row) return res.status(404).json({ error:'not found' });
    row.settings = row.settings ? JSON.parse(row.settings) : defaultSettings();
    res.json(row);
  });
});

app.post('/api/profile/update', upload.single('avatar'), (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const updates = []; const params = [];
  if(req.body.displayname) { updates.push('displayname = ?'); params.push(req.body.displayname); }
  if(req.body.email !== undefined) { updates.push('email = ?'); params.push(req.body.email || null); }
  if(req.body.username) { updates.push('username = ?'); params.push(req.body.username); }
  if(req.file) { updates.push('avatar = ?'); params.push('/uploads/' + path.basename(req.file.path)); }
  if(updates.length === 0) return res.json({ ok:true });
  params.push(req.session.userId);
  db.run("UPDATE users SET " + updates.join(', ') + " WHERE id = ?", params, function(err){
    if(err) return res.status(500).json({ error:'db error' });
    res.json({ ok:true });
  });
});

app.post('/api/password/change', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const oldp = (req.body.oldPassword||'').trim();
  const newp = (req.body.newPassword||'').trim();
  if(!oldp || !newp) return res.status(400).json({ error:'old & new required' });
  db.get("SELECT password_hash FROM users WHERE id = ?", [req.session.userId], async (err,row) => {
    if(err || !row) return res.status(500).json({ error:'db error' });
    const ok = await bcrypt.compare(oldp, row.password_hash);
    if(!ok) return res.status(401).json({ error:'old password incorrect' });
    const nh = await bcrypt.hash(newp, 10);
    db.run("UPDATE users SET password_hash = ? WHERE id = ?", [nh, req.session.userId], () => res.json({ ok:true }));
  });
});

// MESSAGES endpoints: send, upload, and get conversation
app.post('/api/message', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const toId = req.body.toId; const text = req.body.text || '';
  const id = uuidv4();
  db.run("INSERT INTO messages (id, from_id, to_id, content, type, created_at) VALUES (?, ?, ?, ?, 'text', ?)", [id, req.session.userId, toId, text, Date.now()], () => res.json({ ok:true }));
});

app.get('/api/messages/:withId', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const other = req.params.withId;
  db.all("SELECT * FROM messages WHERE (from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?) ORDER BY created_at ASC", [req.session.userId, other, other, req.session.userId], (err,rows) => {
    if(err) return res.status(500).json({ error:'db error' });
    res.json(rows || []);
  });
});

app.post('/api/upload', upload.single('file'), (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const toId = req.body.toId || null; const groupId = req.body.groupId || null;
  const content = '/uploads/' + path.basename(req.file.path);
  const id = uuidv4();
  if(groupId){
    db.run("INSERT INTO group_messages (id, group_id, from_id, content, type, created_at) VALUES (?, ?, ?, ?, ?, ?)", [id, groupId, req.session.userId, content, req.file.mimetype, Date.now()], () => {
      io.to('group_'+groupId).emit('group-message', { id, groupId, fromId: req.session.userId, content, type: req.file.mimetype });
      res.json({ ok:true, url: content });
    });
  } else {
    db.run("INSERT INTO messages (id, from_id, to_id, content, type, created_at) VALUES (?, ?, ?, ?, ?, ?)", [id, req.session.userId, toId, content, req.file.mimetype, Date.now()], () => {
      const toSocket = online[toId];
      if(toSocket) io.to(toSocket).emit('message', { id, fromId: req.session.userId, toId, content, type: req.file.mimetype });
      res.json({ ok:true, url: content });
    });
  }
});

// groups endpoints (same as before)
app.post('/api/group/create', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const name = (req.body.name||'').trim();
  if(!name) return res.status(400).json({ error:'Name required' });
  const id = uuidv4();
  db.run("INSERT INTO groups (id, name, owner_id) VALUES (?, ?, ?)", [id, name, req.session.userId], () => {
    const mid = uuidv4();
    db.run("INSERT INTO group_members (id, group_id, user_id) VALUES (?, ?, ?)", [mid, id, req.session.userId], () => res.json({ ok:true, id, name }));
  });
});
app.post('/api/group/join', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const groupId = req.body.groupId; const id = uuidv4();
  db.run("INSERT INTO group_members (id, group_id, user_id) VALUES (?, ?, ?)", [id, groupId, req.session.userId], (err) => { if(err) return res.status(500).json({ error:'Already a member or DB error' }); res.json({ ok:true }); });
});
app.get('/api/groups', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  db.all("SELECT g.id, g.name FROM groups g JOIN group_members m ON m.group_id = g.id WHERE m.user_id = ?", [req.session.userId], (err,rows) => res.json(rows || []));
});
app.get('/api/group/messages/:groupId', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const groupId = req.params.groupId;
  db.all("SELECT * FROM group_messages WHERE group_id = ? ORDER BY created_at ASC", [groupId], (err,rows) => res.json(rows || []));
});

app.get('/speed-test/file', (req,res) => {
  const size = 1024*1024;
  res.set('Content-Type','application/octet-stream');
  res.send(Buffer.alloc(size,'a'));
});

// pages
app.get('/', (req,res) => res.sendFile(path.join(__dirname,'public','index.html')));
app.get('/login', (req,res) => res.sendFile(path.join(__dirname,'public','pages','login.html')));
app.get('/friends', (req,res) => res.sendFile(path.join(__dirname,'public','pages','friends.html')));
app.get('/chat', (req,res) => res.sendFile(path.join(__dirname,'public','pages','chat.html')));
app.get('/groups', (req,res) => res.sendFile(path.join(__dirname,'public','pages','groups.html')));
app.get('/settings', (req,res) => res.sendFile(path.join(__dirname,'public','pages','settings.html')));
app.get('/profile/:username', (req,res) => res.sendFile(path.join(__dirname,'public','pages','profile.html')));

// socket.io: messages, groups, and call signaling
const online = {};

const voiceRooms = {}; // roomId -> Set of userIds

io.on('connection', socket => {
  console.log('socket connected', socket.id);

  socket.on('identify', data => {
    if(!data || !data.userId) return;
    socket.userId = data.userId;
    online[data.userId] = socket.id;
    console.log('identify', data.userId, '->', socket.id);
    io.emit('online-update', Object.keys(online));
  });

  socket.on('send-message', msg => {
    const id = uuidv4();
    if(!msg || !msg.toId || !msg.fromId) return;
    db.run("INSERT INTO messages (id, from_id, to_id, content, type, created_at) VALUES (?,?,?,?,?,?)",
      [id, msg.fromId, msg.toId, msg.text, msg.type || 'text', Date.now()], () => {
        const target = online[msg.toId];
        if(target) io.to(target).emit('message', { id, fromId: msg.fromId, toId: msg.toId, text: msg.text, created_at: Date.now() });
        // also emit to sender (useful for UI confirmation)
        io.to(socket.id).emit('message-sent', { id, fromId: msg.fromId, toId: msg.toId, text: msg.text, created_at: Date.now() });
    });
  });

  socket.on('send-group-message', m => {
    const id = uuidv4();
    if(!m || !m.groupId || !m.fromId) return;
    db.run("INSERT INTO group_messages (id, group_id, from_id, content, created_at) VALUES (?,?,?,?,?)",
      [id, m.groupId, m.fromId, m.text, Date.now()], () => {
        io.to('group_'+m.groupId).emit('group-message', { id, groupId: m.groupId, fromId: m.fromId, text: m.text, created_at: Date.now() });
    });
  });

  socket.on('join-group', g => {
    if(g && g.groupId) socket.join('group_'+g.groupId);
  });

  // WebRTC signaling passthrough
  socket.on('signal', s => {
    if(!s || !s.to) return;
    const t = online[s.to];
    if(t) io.to(t).emit('signal',{ from: s.from, signal: s.signal });
  // Voice rooms (mesh signaling)
  socket.on('voice-join', data => {
    // data: { room, userId }
    if(!data || !data.room || !data.userId) return;
    const room = data.room;
    const uid = data.userId;
    socket.join('voice_'+room);
    if(!voiceRooms[room]) voiceRooms[room] = new Set();
    // collect existing participants
    const existing = Array.from(voiceRooms[room]);
    voiceRooms[room].add(uid);
    // store mapping if not present
    console.log('voice-join', room, uid);
    // notify existing participants that a new user joined
    existing.forEach(otherId => {
      const otherSocket = online[otherId];
      if(otherSocket) io.to(otherSocket).emit('voice-participant-joined', { room, userId: uid });
    });
    // send existing list to the joiner
    const sck = socket.id;
    io.to(sck).emit('voice-existing', { room, participants: existing });
  });

  socket.on('voice-leave', data => {
    if(!data || !data.room || !data.userId) return;
    const room = data.room; const uid = data.userId;
    socket.leave('voice_'+room);
    if(voiceRooms[room]) { voiceRooms[room].delete(uid); if(voiceRooms[room].size===0) delete voiceRooms[room]; }
    const existing = voiceRooms[room] ? Array.from(voiceRooms[room]) : [];
    existing.forEach(otherId => {
      const otherSocket = online[otherId];
      if(otherSocket) io.to(otherSocket).emit('voice-participant-left', { room, userId: uid });
    });
    console.log('voice-leave', room, uid);
  });

  socket.on('voice-signal', s => {
    // s: { to, from, signal }
    if(!s || !s.to) return;
    const t = online[s.to];
    if(t) io.to(t).emit('voice-signal', { from: s.from, signal: s.signal });
  });

  socket.on('voice-mute', data => {
    if(!data || !data.to) return;
    const target = online[data.to];
    if(target) io.to(target).emit('voice-mute', { from: data.from, muted: data.muted });
  });

  socket.on('voice-screen-start', data => {
    if(!data || !data.to) return;
    const target = online[data.to];
    if(target) io.to(target).emit('voice-screen-start', { from: data.from });
  });
  socket.on('voice-screen-stop', data => {
    if(!data || !data.to) return;
    const target = online[data.to];
    if(target) io.to(target).emit('voice-screen-stop', { from: data.from });
  });

  });

  // CALL flow
  socket.on('call-request', data => {
    const to = data.to; const from = data.from; const callId = uuidv4();
    const target = online[to];
    if(target){
      io.to(target).emit('incoming-call', { callId, from });
      io.to(socket.id).emit('call-request-sent', { callId });
    } else {
      io.to(socket.id).emit('call-failed', { reason: 'user-offline' });
    }
  });

  socket.on('call-accept', data => {
    const callId = data.callId; const to = data.to; const from = data.from;
    const target = online[to];
    if(target){
      io.to(target).emit('call-accepted', { callId, from });
    }
  });

  socket.on('call-reject', data => {
    const callId = data.callId; const to = data.to;
    const target = online[to];
    if(target) io.to(target).emit('call-rejected', { callId });
  // forward mute/unmute status to peer
  
  // forward screen-share start/stop events to peer
  socket.on('screen-share-start', data => {
    if(!data || !data.to) return;
    const target = online[data.to];
    if(target) io.to(target).emit('screen-share-start', { from: data.from });
  });
  socket.on('screen-share-stop', data => {
    if(!data || !data.to) return;
    const target = online[data.to];
    if(target) io.to(target).emit('screen-share-stop', { from: data.from });
  });
socket.on('mute', data => {
    if(!data || !data.to) return;
    const target = online[data.to];
    if(target) io.to(target).emit('peer-muted', { userId: data.from, muted: data.muted });
  });

  });

  socket.on('call-end', data => {
    const callId = data.callId; const to = data.to;
    const target = online[to];
    if(target) io.to(target).emit('call-ended', { callId });
  });

  socket.on('disconnect', () => {
    if(socket.userId){
      delete online[socket.userId];
      io.emit('online-update', Object.keys(online));
    }
    console.log('socket disconnected', socket.id);
  });
});
;


// Message edit endpoint
app.patch('/api/messages/:id', express.json(), (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const id = req.params.id;
  const content = req.body.content;
  if(content === undefined) return res.status(400).json({ error:'no content' });
  db.run("UPDATE messages SET content = ? WHERE id = ?", [content, id], function(err){
    if(err) return res.status(500).json({ error:'db' });
    // fetch message to get to_id
    db.get("SELECT to_id, from_id FROM messages WHERE id = ?", [id], (e,row)=>{
      if(row){
        const target = online[row.to_id];
        if(target) io.to(target).emit('message-updated', { id, content });
        // notify sender as well
        io.emit('message-updated', { id, content });
      }
      res.json({ ok:true });
    });
  });
});

// Message delete endpoint
app.delete('/api/messages/:id', (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const id = req.params.id;
  // optional: verify ownership - skipping strict check for simplicity
  db.get("SELECT to_id, from_id FROM messages WHERE id = ?", [id], (e,row)=>{
    db.run("DELETE FROM messages WHERE id = ?", [id], function(err){
      if(err) return res.status(500).json({ error:'db' });
      if(row){
        const target = online[row.to_id];
        if(target) io.to(target).emit('message-deleted', { id });
        io.emit('message-deleted', { id });
      }
      res.json({ ok:true });
    });
  });
});

// Add reaction to message
app.post('/api/messages/:id/reactions', express.json(), (req,res) => {
  if(!req.session.userId) return res.status(401).json({ error:'login required' });
  const messageId = req.params.id;
  const reaction = req.body.reaction;
  const userId = req.session.userId;
  if(!reaction) return res.status(400).json({ error:'no reaction' });
  const rid = uuidv4();
  db.run("INSERT INTO message_reactions (id, message_id, user_id, reaction, created_at) VALUES (?,?,?,?,?)",
    [rid, messageId, userId, reaction, Date.now()], function(err){
      if(err) return res.status(500).json({ error:'db' });
      // fetch message to notify involved user
      db.get("SELECT to_id, from_id FROM messages WHERE id = ?", [messageId], (e,row)=>{
        if(row){
          const target = online[row.to_id];
          if(target) io.to(target).emit('message-reaction', { messageId, reaction, userId });
          io.emit('message-reaction', { messageId, reaction, userId });
        }
        res.json({ ok:true });
      });
  });
});
server.listen(PORT, () => console.log('Chatpad full running on port', PORT));
