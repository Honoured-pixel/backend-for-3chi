const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "32kb" }));

const allowedOrigin = process.env.ALLOWED_ORIGIN || "*";
app.use(cors({
  origin: allowedOrigin === "*" ? true : allowedOrigin.split(",").map(x => x.trim()),
  credentials: true
}));

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const PAYLOAD_MASTER_SECRET = process.env.PAYLOAD_MASTER_SECRET;

const DEMO_EMAIL = (process.env.DEMO_EMAIL || "demo@example.test").trim().toLowerCase();
const DEMO_PASSWORD = process.env.DEMO_PASSWORD || "ChangeThisTestPassword!";
const DEMO_LICENSE_KEY = process.env.DEMO_LICENSE_KEY || "TEST-ONLY-KEY-0001";

const EMAIL_USER = Object.freeze({
  id: 78,
  name: process.env.DEMO_NAME || "Demo User",
  email: DEMO_EMAIL,
  hasLicense: true
});

const LICENSE_USER = Object.freeze({
  id: 1378,
  name: "License Key Holder",
  email: "key-holder@example.test",
  hasLicense: true,
  licenseType: "custom",
  scope: "main",
  licenseExpiresAt: null
});

const TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
const PAYLOAD_TTL_MS = 5 * 60 * 1000;

// In-memory for this mock. Use a database for durable bindings.
const deviceBindings = new Map();

if (!JWT_SECRET || Buffer.byteLength(JWT_SECRET) < 32) {
  console.error("Configuration error: JWT_SECRET must be at least 32 bytes.");
  process.exit(1);
}
if (!PAYLOAD_MASTER_SECRET || Buffer.byteLength(PAYLOAD_MASTER_SECRET) < 32) {
  console.error("Configuration error: PAYLOAD_MASTER_SECRET must be at least 32 bytes.");
  process.exit(1);
}
if (!DEMO_PASSWORD || !DEMO_LICENSE_KEY) {
  console.error("Configuration error: DEMO_PASSWORD and DEMO_LICENSE_KEY are required.");
  process.exit(1);
}

function makeToken(user, extraClaims = {}) {
  return jwt.sign(
    { id: user.id, email: user.email, name: user.name, ...extraClaims },
    JWT_SECRET,
    { algorithm: "HS256", expiresIn: TOKEN_TTL_SECONDS }
  );
}

function isValidDeviceId(value) {
  return typeof value === "string" &&
    value.length >= 8 &&
    value.length <= 80 &&
    /^[A-Za-z0-9-]+$/.test(value);
}

function authenticateBearer(req, res, next) {
  const authorization = req.get("authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return res.status(401).json({ success: false, message: "Missing bearer token" });
  }

  try {
    req.auth = jwt.verify(match[1], JWT_SECRET, { algorithms: ["HS256"] });
    next();
  } catch {
    return res.status(401).json({ success: false, message: "Invalid or expired token" });
  }
}

function createEncryptedTestPayload(deviceId) {
  // Synthetic JSON fixture only; never a DLL or third-party protected payload.
  const plaintext = Buffer.from(JSON.stringify({
    type: "mock-test-fixture",
    message: "Synthetic payload for API integration testing",
    deviceId,
    generatedAt: Date.now()
  }), "utf8");

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const info = Buffer.from("pikaloader-api-mock:v1", "utf8");

  const derivedKey = Buffer.from(crypto.hkdfSync(
    "sha256",
    Buffer.from(PAYLOAD_MASTER_SECRET, "utf8"),
    salt,
    info,
    32
  ));

  const cipher = crypto.createCipheriv("aes-256-gcm", derivedKey, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    v: 1,
    alg: "AES-256-GCM",
    kdf: "HKDF-SHA256",
    salt: salt.toString("base64url"),
    iv: iv.toString("base64url"),
    ct: ciphertext.toString("base64url"),
    tag: tag.toString("base64url"),
    exp: Date.now() + PAYLOAD_TTL_MS
  };
}

// Health endpoint for Render checks; not part of the three captured API routes.
app.get("/", (_req, res) => {
  res.status(200).json({
    service: "API protocol mock",
    mode: "test-only",
    status: "ok"
  });
});

// API 1: email/password login. Cookie carries the JWT; body matches captured shape.
app.post("/api/auth/login", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (email !== DEMO_EMAIL || password !== DEMO_PASSWORD) {
    return res.status(401).json({
      success: false,
      message: "Invalid test credentials"
    });
  }

  const token = makeToken(EMAIL_USER, { authMethod: "email" });

  res.cookie("token", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: process.env.NODE_ENV === "production" ? "none" : "lax",
    maxAge: TOKEN_TTL_SECONDS * 1000,
    path: "/"
  });

  res.set("Cache-Control", "no-store");
  return res.status(200).json({
    success: true,
    user: EMAIL_USER
  });
});

// API 2: test license key + device login. Key is synthetic and configured by you.
app.post("/api/auth/key-login", (req, res) => {
  const key = String(req.body?.key || "").trim();
  const deviceId = String(req.body?.deviceId || "").trim();

  if (!isValidDeviceId(deviceId)) {
    return res.status(400).json({ success: false, message: "Invalid deviceId" });
  }
  if (key !== DEMO_LICENSE_KEY) {
    return res.status(401).json({ success: false, message: "Invalid test license key" });
  }

  const boundDevice = deviceBindings.get(key);
  if (boundDevice && boundDevice !== deviceId) {
    return res.status(403).json({
      success: false,
      message: "Test license key is already bound to another device"
    });
  }

  deviceBindings.set(key, deviceId);
  const token = makeToken(LICENSE_USER, {
    authMethod: "license",
    deviceId
  });

  res.set("Cache-Control", "no-store");
  return res.status(200).json({
    success: true,
    token,
    fresh: false,
    user: { ...LICENSE_USER, deviceId }
  });
});

// API 3: authenticated encrypted test-payload metadata.
app.get("/api/payload/dll-url", authenticateBearer, (req, res) => {
  const deviceId = String(req.query.deviceId || "").trim();

  if (!isValidDeviceId(deviceId)) {
    return res.status(400).json({ success: false, message: "Invalid deviceId" });
  }
  if (req.auth.authMethod !== "license" || !req.auth.deviceId) {
    return res.status(403).json({
      success: false,
      message: "License authentication required"
    });
  }
  if (req.auth.deviceId !== deviceId) {
    return res.status(403).json({
      success: false,
      message: "Device ID does not match token"
    });
  }
  if (deviceBindings.get(DEMO_LICENSE_KEY) !== deviceId) {
    return res.status(403).json({
      success: false,
      message: "Device is not bound to this test license"
    });
  }

  res.set("Cache-Control", "no-store");
  return res.status(200).json(createEncryptedTestPayload(deviceId));
});

app.use((_req, res) => {
  res.status(404).json({ success: false, message: "Not found" });
});

app.use((err, _req, res, _next) => {
  if (err instanceof SyntaxError && "body" in err) {
    return res.status(400).json({ success: false, message: "Invalid JSON body" });
  }
  console.error("Unhandled request error:", err.message);
  return res.status(500).json({ success: false, message: "Internal server error" });
});

app.listen(PORT, () => {
  console.log(`API protocol mock listening on port ${PORT}`);
});
