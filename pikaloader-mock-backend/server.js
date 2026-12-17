const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "32kb" }));
app.use(cors({ origin: true, credentials: true }));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DEMO_EMAIL = (process.env.DEMO_EMAIL || "demo@example.test").toLowerCase();
const DEMO_PASSWORD = process.env.DEMO_PASSWORD || "ChangeMeForTesting123!";
const DEMO_LICENSE_KEY = process.env.DEMO_LICENSE_KEY || "TEST-ONLY-KEY-0001";

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Set JWT_SECRET to a random value of at least 32 characters.");
  process.exit(1);
}

// Deliberately synthetic test identities. Nothing here connects to another service.
const emailUser = {
  id: 1,
  name: "Demo User",
  email: DEMO_EMAIL,
  hasLicense: true
};

const keyUser = {
  id: 1001,
  name: "Demo License Holder",
  email: "demo-license@example.test",
  hasLicense: true,
  licenseType: "test",
  scope: "mock",
  licenseExpiresAt: null
};

const boundDevices = new Map();

function issueToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, name: user.name },
    JWT_SECRET,
    { algorithm: "HS256", expiresIn: "30d" }
  );
}

function requireBearer(req, res, next) {
  const header = req.get("authorization") || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) return res.status(401).json({ success: false, message: "Missing bearer token" });

  try {
    req.auth = jwt.verify(match[1], JWT_SECRET, { algorithms: ["HS256"] });
    next();
  } catch {
    return res.status(401).json({ success: false, message: "Invalid or expired token" });
  }
}

app.get("/", (_req, res) => {
  res.json({ service: "API protocol mock", mode: "test-only", status: "ok" });
});

app.post("/api/auth/login", (req, res) => {
  const email = String(req.body?.email || "").toLowerCase();
  const password = String(req.body?.password || "");

  if (email !== DEMO_EMAIL || password !== DEMO_PASSWORD) {
    return res.status(401).json({ success: false, message: "Invalid test credentials" });
  }

  const token = issueToken(emailUser);
  res.cookie("token", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "none",
    maxAge: 30 * 24 * 60 * 60 * 1000,
    path: "/"
  });

  return res.status(200).json({ success: true, user: emailUser });
});

app.post("/api/auth/key-login", (req, res) => {
  const key = String(req.body?.key || "");
  const deviceId = String(req.body?.deviceId || "");

  if (!/^[A-Za-z0-9-]{8,80}$/.test(deviceId)) {
    return res.status(400).json({ success: false, message: "Invalid deviceId" });
  }
  if (key !== DEMO_LICENSE_KEY) {
    return res.status(401).json({ success: false, message: "Invalid test license key" });
  }

  const existingDevice = boundDevices.get(key);
  if (existingDevice && existingDevice !== deviceId) {
    return res.status(403).json({ success: false, message: "Test key is bound to another device" });
  }
  boundDevices.set(key, deviceId);

  const token = issueToken(keyUser);
  return res.status(200).json({
    success: true,
    token,
    fresh: false,
    user: { ...keyUser, deviceId }
  });
});

app.get("/api/payload/dll-url", requireBearer, (req, res) => {
  const deviceId = String(req.query.deviceId || "");
  if (!deviceId || !/^[A-Za-z0-9-]{8,80}$/.test(deviceId)) {
    return res.status(400).json({ success: false, message: "Invalid deviceId" });
  }

  // This is intentionally non-decryptable placeholder data, not a DLL or real payload.
  // Replace only with a harmless test fixture that you own and are authorized to distribute.
  const response = {
    v: 1,
    alg: "AES-256-GCM",
    kdf: "HKDF-SHA256",
    salt: crypto.randomBytes(16).toString("base64url"),
    iv: crypto.randomBytes(12).toString("base64url"),
    ct: "MOCK_ONLY_NO_REAL_CIPHERTEXT",
    tag: "MOCK_ONLY_NO_AUTH_TAG",
    exp: Date.now() + 5 * 60 * 1000
  };

  res.set("Cache-Control", "no-store");
  return res.status(200).json(response);
});

app.use((_req, res) => res.status(404).json({ success: false, message: "Not found" }));

app.listen(PORT, () => {
  console.log(`Mock API listening on port ${PORT}`);
});
