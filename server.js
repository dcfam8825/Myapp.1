const express = require("express");
const helmet = require("helmet");
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());
app.use(helmet());

const SECRET = "mysecretkey";

// =====================
// DATABASE SETUP
// =====================
const dbFile = path.join(__dirname, "db.json");

if (!fs.existsSync(dbFile)) {
  fs.writeFileSync(dbFile, JSON.stringify({ users: [] }, null, 2));
}

function readDB() {
  return JSON.parse(fs.readFileSync(dbFile));
}

function writeDB(data) {
  fs.writeFileSync(dbFile, JSON.stringify(data, null, 2));
}

// =====================
// AUTH MIDDLEWARE
// =====================
function authenticate(req, res, next) {
  const header = req.headers["authorization"];

  if (!header) {
    return res.json({ message: "No token provided" });
  }

  const token = header.split(" ")[1];

  jwt.verify(token, SECRET, (err, user) => {
    if (err) {
      return res.json({ message: "Invalid token" });
    }

    req.user = user;
    next();
  });
}

// =====================
// ROUTES
// =====================

// home
app.get("/", (req, res) => {
  res.send("Server running with JWT auth + file DB");
});
app.get("/", (req, res) => {
  res.send("Server running with JWT auth + file DB");
});

// health check 👇 ADD THIS HERE
app.get("/health", (req, res) => {
  res.json({ status: "ok", time: new Date() });
});


// test route
app.get("/test", (req, res) => {
  res.json({ ok: true });
});

// register
app.post("/register", async (req, res) => {
  const db = readDB();
  const { email, password } = req.body;

  const exists = db.users.find(u => u.email === email);
  if (exists) {
    return res.json({ message: "User already exists" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const user = {
    id: db.users.length + 1,
    email,
    password: hashedPassword
  };

  db.users.push(user);
  writeDB(db);

  res.json({
    message: "User registered",
    userId: user.id
  });
});

// login (returns JWT)
app.post("/login", async (req, res) => {
  const db = readDB();
  const { email, password } = req.body;

  const user = db.users.find(u => u.email === email);

  if (!user) {
    return res.json({ message: "User not found" });
  }

  const valid = await bcrypt.compare(password, user.password);

  if (!valid) {
    return res.json({ message: "Invalid password" });
  }

  const token = jwt.sign(
    { userId: user.id, email: user.email },
    SECRET,
    { expiresIn: "1h" }
  );

  res.json({
    message: "Login success",
    token
  });
});

// protected users route
app.get("/users", authenticate, (req, res) => {
  const db = readDB();
  res.json(db.users);
});

// =====================
// START SERVER
// =====================
app.listen(3000, () => {
  console.log("Server running on port 3000");
});
