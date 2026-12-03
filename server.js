require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = Number(process.env.PORT || 3000);
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "jessicastore89@gmail.com").toLowerCase();
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET to a random value of at least 32 characters in .env");
  process.exit(1);
}
if (process.env.TRUST_PROXY === "true") app.set("trust proxy", 1);

const dataDir = path.join(__dirname, "data");
const uploadDir = path.join(__dirname, "private_uploads");
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(uploadDir, { recursive: true });
const db = new Database(path.join(dataDir, "buzzer.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, photo_path TEXT, role TEXT NOT NULL DEFAULT 'member',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS wallets (
 user_id TEXT PRIMARY KEY REFERENCES users(id),
 main_balance INTEGER NOT NULL DEFAULT 0 CHECK(main_balance >= 0),
 buzzer_balance INTEGER NOT NULL DEFAULT 0 CHECK(buzzer_balance >= 0)
);
CREATE TABLE IF NOT EXISTS deposits (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL REFERENCES users(id),
 amount INTEGER NOT NULL CHECK(amount > 0), method TEXT NOT NULL, sender TEXT NOT NULL,
 proof_path TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS withdrawals (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL REFERENCES users(id),
 wallet TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount > 0), method TEXT NOT NULL,
 account TEXT NOT NULL, recipient TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS tasks (
 id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT NOT NULL REFERENCES users(id),
 title TEXT NOT NULL, instructions TEXT NOT NULL, proof_rule TEXT NOT NULL,
 pay_each INTEGER NOT NULL CHECK(pay_each >= 200), slots INTEGER NOT NULL CHECK(slots > 0),
 filled INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS claims (
 id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL REFERENCES tasks(id),
 worker_id TEXT NOT NULL REFERENCES users(id), status TEXT NOT NULL DEFAULT 'working',
 proof_path TEXT, proof_note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(task_id, worker_id)
);
CREATE TABLE IF NOT EXISTS ledger (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL REFERENCES users(id),
 wallet TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL,
 amount INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS settings (
 key TEXT PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL REFERENCES users(id),
 message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const defaultSettings = {
 bank: "SeaBank", account: "901631690540", owner: "",
 dana: "", ovo: "", gopay: "", qr_text: ""
};
const putSetting = db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)");
for (const [k,v] of Object.entries(defaultSettings)) putSetting.run(k, String(v));
const getSettings = () => Object.fromEntries(db.prepare("SELECT key,value FROM settings").all().map(x => [x.key,x.value]));

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "200kb" }));
app.use(express.urlencoded({ extended: false, limit: "200kb" }));
const sessionMiddleware = session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDir }),
  name: "buzzer.sid", secret: SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7*24*60*60*1000 }
});
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, "public")));
const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const upload = multer({
  storage: multer.diskStorage({
    destination: (_,__,cb) => cb(null, uploadDir),
    filename: (_,file,cb) => cb(null, `${Date.now()}-${Math.random().toString(36).slice(2)}${path.extname(file.originalname).toLowerCase().slice(0,8)}`)
  }),
  limits: { fileSize: 5*1024*1024 },
  fileFilter: (_,file,cb) => {
    if (!["image/jpeg","image/png","image/webp","application/pdf"].includes(file.mimetype)) return cb(new Error("File harus JPG, PNG, WEBP, atau PDF."));
    cb(null,true);
  }
});
const uid = () => "BZ-" + Math.floor(100000 + Math.random()*900000);
const current = req => req.session.user || null;
function requireAuth(req,res,next){ if(!current(req)) return res.status(401).json({error:"Silakan login."}); next(); }
function requireAdmin(req,res,next){ if(!current(req) || current(req).role!=="admin") return res.status(403).json({error:"Akses admin ditolak."}); next(); }
function ledger(userId,wallet,kind,detail,amount){db.prepare("INSERT INTO ledger(user_id,wallet,kind,detail,amount) VALUES(?,?,?,?,?)").run(userId,wallet,kind,detail,amount);}
function tx(fn){const wrapped=db.transaction(fn);return wrapped();}
const walletRow = id => db.prepare("SELECT * FROM wallets WHERE user_id=?").get(id);
function publicUser(u){return {id:u.id,name:u.name,email:u.email,role:u.role,photo:!!u.photo_path};}

app.post("/api/register",authLimiter,async(req,res)=>{
 try{
  const name=String(req.body.name||"").trim(),email=String(req.body.email||"").trim().toLowerCase(),password=String(req.body.password||"");
  if(name.length<2||name.length>60||! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<10) return res.status(400).json({error:"Nama/email tidak valid. Kata sandi minimal 10 karakter."});
  if(db.prepare("SELECT 1 FROM users WHERE email=?").get(email)) return res.status(409).json({error:"Email sudah terdaftar."});
  let id; do{id=uid()}while(db.prepare("SELECT 1 FROM users WHERE id=?").get(id));
  const role=email===ADMIN_EMAIL?"admin":"member",hash=await bcrypt.hash(password,12);
  tx(()=>{db.prepare("INSERT INTO users(id,name,email,password_hash,role) VALUES(?,?,?,?,?)").run(id,name,email,hash,role);db.prepare("INSERT INTO wallets(user_id) VALUES(?)").run(id)});
  req.session.user={id,name,email,role};res.json({user:req.session.user});
 }catch(e){console.error(e);res.status(500).json({error:"Gagal membuat akun."});}
});
app.post("/api/login",authLimiter,async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(),password=String(req.body.password||"");
 const u=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!u||!(await bcrypt.compare(password,u.password_hash)))return res.status(401).json({error:"Email atau kata sandi salah."});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:"Gagal membuat sesi."});req.session.user=publicUser(u);res.json({user:req.session.user});});
});
app.post("/api/logout",requireAuth,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",requireAuth,(req,res)=>{
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(current(req).id),w=walletRow(u.id);
 res.json({user:publicUser(u),wallets:{main:w.main_balance,buzzer:w.buzzer_balance}});
});
app.patch("/api/profile",requireAuth,(req,res)=>{
 const name=String(req.body.name||"").trim();if(name.length<2||name.length>60)return res.status(400).json({error:"Nama tidak valid."});
 db.prepare("UPDATE users SET name=? WHERE id=?").run(name,current(req).id);req.session.user.name=name;res.json({ok:true});
});
app.post("/api/profile/photo",requireAuth,upload.single("file"),(req,res)=>{
 if(!req.file)return res.status(400).json({error:"Pilih foto."});
 db.prepare("UPDATE users SET photo_path=? WHERE id=?").run(req.file.filename,current(req).id);res.json({ok:true});
});
app.get("/api/profile/photo/:id",requireAuth,(req,res)=>{
 const u=db.prepare("SELECT photo_path FROM users WHERE id=?").get(req.params.id);
 if(!u||!u.photo_path)return res.sendStatus(404);res.sendFile(path.join(uploadDir,u.photo_path));
});

app.get("/api/payment-settings",requireAuth,(req,res)=>res.json(getSettings()));
app.post("/api/deposits",requireAuth,upload.single("proof"),(req,res)=>{
 const amount=Number(req.body.amount),method=String(req.body.method||""),sender=String(req.body.sender||"").trim();
 if(!Number.isSafeInteger(amount)||amount<1000||!method||!sender||!req.file)return res.status(400).json({error:"Nominal minimal Rp1.000 dan bukti transfer wajib."});
 const info=db.prepare("INSERT INTO deposits(user_id,amount,method,sender,proof_path) VALUES(?,?,?,?,?)").run(current(req).id,amount,method,sender,req.file.filename);
 ledger(current(req).id,"buzzer","deposit_pending","Pengajuan isi saldo menunggu pemeriksaan",0);
 res.json({ok:true,id:info.lastInsertRowid});
});
app.get("/api/admin/deposits",requireAuth,requireAdmin,(req,res)=>res.json(db.prepare("SELECT id,user_id,amount,method,sender,status,created_at FROM deposits ORDER BY id DESC").all()));
app.get("/api/admin/deposits/:id/proof",requireAuth,requireAdmin,(req,res)=>{
 const d=db.prepare("SELECT proof_path FROM deposits WHERE id=?").get(req.params.id);if(!d)return res.sendStatus(404);res.sendFile(path.join(uploadDir,d.proof_path));
});
app.post("/api/admin/deposits/:id/review",requireAuth,requireAdmin,(req,res)=>{
 const approve=req.body.approve===true;
 tx(()=>{
  const d=db.prepare("SELECT * FROM deposits WHERE id=?").get(req.params.id);if(!d||d.status!=="pending")throw Error("Deposit tidak ditemukan atau sudah diproses.");
  db.prepare("UPDATE deposits SET status=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").run(approve?"approved":"rejected",d.id);
  if(approve){db.prepare("UPDATE wallets SET buzzer_balance=buzzer_balance+? WHERE user_id=?").run(d.amount,d.user_id);ledger(d.user_id,"buzzer","deposit","Isi saldo disetujui admin",d.amount);}
 });res.json({ok:true});
});

app.post("/api/tasks",requireAuth,(req,res)=>{
 const title=String(req.body.title||"").trim(),instructions=String(req.body.instructions||"").trim(),proofRule=String(req.body.proof_rule||"").trim(),pay=Number(req.body.pay_each),slots=Number(req.body.slots),total=pay*slots;
 if(title.length<3||instructions.length<5||proofRule.length<2||!Number.isSafeInteger(pay)||pay<200||!Number.isSafeInteger(slots)||slots<1||slots>500||!Number.isSafeInteger(total))return res.status(400).json({error:"Data tugas tidak valid. Bayaran minimum Rp200."});
 tx(()=>{const w=walletRow(current(req).id);if(w.buzzer_balance<total)throw Error("Saldo BUZZER tidak cukup untuk menahan anggaran tugas.");
 db.prepare("UPDATE wallets SET buzzer_balance=buzzer_balance-? WHERE user_id=?").run(total,current(req).id);
 const r=db.prepare("INSERT INTO tasks(owner_id,title,instructions,proof_rule,pay_each,slots) VALUES(?,?,?,?,?,?)").run(current(req).id,title,instructions,proofRule,pay,slots);
 ledger(current(req).id,"buzzer","task_escrow",`Anggaran ditahan untuk tugas #${r.lastInsertRowid}`,-total);});
 res.json({ok:true});
});
app.get("/api/tasks",requireAuth,(req,res)=>res.json(db.prepare(`SELECT t.*,u.name AS owner_name FROM tasks t JOIN users u ON u.id=t.owner_id WHERE t.status='open' AND t.filled<t.slots ORDER BY t.id DESC`).all()));
app.post("/api/tasks/:id/claim",requireAuth,(req,res)=>{
 const taskId=Number(req.params.id),me=current(req).id;
 try{tx(()=>{const t=db.prepare("SELECT * FROM tasks WHERE id=?").get(taskId);if(!t||t.status!=="open"||t.filled>=t.slots)throw Error("Tugas tidak tersedia.");if(t.owner_id===me)throw Error("Tidak bisa mengambil tugas sendiri.");
 db.prepare("INSERT INTO claims(task_id,worker_id) VALUES(?,?)").run(taskId,me);db.prepare("UPDATE tasks SET filled=filled+1 WHERE id=?").run(taskId);});res.json({ok:true});}catch(e){res.status(400).json({error:e.message});}
});
app.post("/api/claims/:id/proof",requireAuth,upload.single("proof"),(req,res)=>{
 const c=db.prepare("SELECT * FROM claims WHERE id=? AND worker_id=?").get(req.params.id,current(req).id);
 if(!c||!["working","rejected"].includes(c.status)||!req.file)return res.status(400).json({error:"Klaim tidak ditemukan atau bukti belum dipilih."});
 db.prepare("UPDATE claims SET status='review',proof_path=?,proof_note=? WHERE id=?").run(req.file.filename,String(req.body.note||"").slice(0,1000),c.id);res.json({ok:true});
});
app.get("/api/my/tasks",requireAuth,(req,res)=>{
 res.json({created:db.prepare("SELECT * FROM tasks WHERE owner_id=? ORDER BY id DESC").all(current(req).id),
 claimed:db.prepare("SELECT c.*,t.title,t.pay_each FROM claims c JOIN tasks t ON t.id=c.task_id WHERE c.worker_id=? ORDER BY c.id DESC").all(current(req).id)});
});
app.get("/api/admin/claims",requireAuth,requireAdmin,(req,res)=>res.json(db.prepare(`SELECT c.*,t.title,t.pay_each,t.owner_id FROM claims c JOIN tasks t ON t.id=c.task_id WHERE c.status='review' ORDER BY c.id DESC`).all()));
app.get("/api/admin/claims/:id/proof",requireAuth,requireAdmin,(req,res)=>{
 const c=db.prepare("SELECT proof_path FROM claims WHERE id=?").get(req.params.id);if(!c||!c.proof_path)return res.sendStatus(404);res.sendFile(path.join(uploadDir,c.proof_path));
});
app.post("/api/admin/claims/:id/review",requireAuth,requireAdmin,(req,res)=>{
 const approve=req.body.approve===true;
 try{tx(()=>{const c=db.prepare("SELECT c.*,t.pay_each,t.title,t.owner_id FROM claims c JOIN tasks t ON t.id=c.task_id WHERE c.id=?").get(req.params.id);if(!c||c.status!=="review")throw Error("Bukti tidak ditemukan atau sudah diperiksa.");
 db.prepare("UPDATE claims SET status=? WHERE id=?").run(approve?"approved":"rejected",c.id);
 if(approve){db.prepare("UPDATE wallets SET buzzer_balance=buzzer_balance+? WHERE user_id=?").run(c.pay_each,c.worker_id);ledger(c.worker_id,"buzzer","task_reward",`Imbalan tugas disetujui: ${c.title}`,c.pay_each);
 // release this worker's share of the held budget; unused slots remain held until owner closes task (future admin action).
 }else{db.prepare("UPDATE tasks SET filled=MAX(0,filled-1) WHERE id=?").run(c.task_id);}
 });res.json({ok:true});}catch(e){res.status(400).json({error:e.message});}
});

app.post("/api/withdrawals",requireAuth,(req,res)=>{
 const wallet=String(req.body.wallet||""),amount=Number(req.body.amount),method=String(req.body.method||""),account=String(req.body.account||"").trim(),recipient=String(req.body.recipient||"").trim();
 if(!["main","buzzer"].includes(wallet)||!Number.isSafeInteger(amount)||amount<1000||!method||!account||!recipient)return res.status(400).json({error:"Data penarikan tidak valid. Minimal Rp1.000."});
 try{tx(()=>{const w=walletRow(current(req).id),col=wallet==="main"?"main_balance":"buzzer_balance";if(w[col]<amount)throw Error("Saldo tidak mencukupi.");db.prepare(`UPDATE wallets SET ${col}=${col}-? WHERE user_id=?`).run(amount,current(req).id);
 db.prepare("INSERT INTO withdrawals(user_id,wallet,amount,method,account,recipient) VALUES(?,?,?,?,?,?)").run(current(req).id,wallet,amount,method,account,recipient);ledger(current(req).id,wallet,"withdraw_pending","Pengajuan withdraw menunggu admin",-amount);});res.json({ok:true});}catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/admin/withdrawals",requireAuth,requireAdmin,(req,res)=>res.json(db.prepare("SELECT * FROM withdrawals ORDER BY id DESC").all()));
app.post("/api/admin/withdrawals/:id/review",requireAuth,requireAdmin,(req,res)=>{
 const paid=req.body.paid===true;
 try{tx(()=>{const w=db.prepare("SELECT * FROM withdrawals WHERE id=?").get(req.params.id);if(!w||w.status!=="pending")throw Error("Withdraw sudah diproses atau tidak ditemukan.");
 db.prepare("UPDATE withdrawals SET status=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").run(paid?"paid":"rejected",w.id);
 if(!paid){const col=w.wallet==="main"?"main_balance":"buzzer_balance";db.prepare(`UPDATE wallets SET ${col}=${col}+? WHERE user_id=?`).run(w.amount,w.user_id);ledger(w.user_id,w.wallet,"withdraw_refund","Withdraw ditolak; saldo dikembalikan",w.amount);}
 });res.json({ok:true});}catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/admin/settings",requireAuth,requireAdmin,(req,res)=>res.json(getSettings()));
app.put("/api/admin/settings",requireAuth,requireAdmin,(req,res)=>{
 const allowed=["bank","account","owner","dana","ovo","gopay","qr_text"];
 const stmt=db.prepare("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value");
 tx(()=>allowed.forEach(k=>stmt.run(k,String(req.body[k]||"").slice(0,500))));res.json({ok:true});
});
app.get("/api/history",requireAuth,(req,res)=>res.json(db.prepare("SELECT * FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 200").all(current(req).id)));
app.get("/api/admin/users",requireAuth,requireAdmin,(req,res)=>res.json(db.prepare("SELECT id,name,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 500").all()));

app.get("/api/chat/messages",requireAuth,(req,res)=>res.json(db.prepare("SELECT m.id,m.user_id,m.message,m.created_at,u.name FROM messages m JOIN users u ON u.id=m.user_id ORDER BY m.id DESC LIMIT 100").all().reverse()));
app.post("/api/chat/messages",requireAuth,(req,res)=>{
 const message=String(req.body.message||"").trim();if(!message||message.length>2000)return res.status(400).json({error:"Pesan kosong atau terlalu panjang."});
 const r=db.prepare("INSERT INTO messages(user_id,message) VALUES(?,?)").run(current(req).id,message);
 const payload={id:r.lastInsertRowid,user_id:current(req).id,name:current(req).name,message,created_at:new Date().toISOString()};
 io.emit("chat:message",payload);res.json(payload);
});
io.use((socket,next)=>{const req=socket.request;if(req.session?.user)next();else next(new Error("Unauthorized"));});
io.on("connection",socket=>{});
app.use((err,req,res,next)=>{console.error(err);if(res.headersSent)return next(err);res.status(400).json({error:err.message||"Permintaan gagal."});});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
server.listen(PORT,()=>console.log(`BUZZER V3 running on http://localhost:${PORT}`));
