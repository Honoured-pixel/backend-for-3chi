# Complete API Protocol Mock v2.0

This project implements every API route present in the supplied HTTP captures:
1. `POST /api/auth/login`
2. `POST /api/auth/key-login`
3. `GET /api/payload/dll-url?deviceId=...`

It is an isolated test backend. It uses synthetic credentials and encrypts a harmless JSON fixture. It does not impersonate a third-party service, validate production licenses, or distribute a protected DLL.

## Render deployment

If these files are in a subfolder, set Render **Root Directory** to that folder. Otherwise leave Root Directory blank.

- Build command: `npm install`
- Start command: `npm start`

Set these environment variables in Render:
- `DEMO_EMAIL`: test email (default `demo@example.test`)
- `DEMO_PASSWORD`: your own test-only password
- `DEMO_LICENSE_KEY`: your own test-only key
- `JWT_SECRET`: random secret, at least 32 bytes
- `PAYLOAD_MASTER_SECRET`: a different random secret, at least 32 bytes
- `NODE_ENV`: `production`

The included `render.yaml` asks Render to generate the two secrets. If you already have a Render service, verify both secret variables exist in its Environment page. Do not paste secrets into chat or commit them to GitHub.

## Route contracts

### 1) Email login
`POST /api/auth/login`

Request:
```json
{"email":"demo@example.test","password":"YOUR_TEST_PASSWORD"}
```

Success response shape:
```json
{"success":true,"user":{"id":78,"name":"Demo User","email":"demo@example.test","hasLicense":true}}
```
Also sets an HTTP-only `token` cookie. The cookie's JWT is not included in the JSON body, matching the supplied capture's response shape.

### 2) License key login
`POST /api/auth/key-login`

Request:
```json
{"key":"YOUR_TEST_LICENSE_KEY","deviceId":"180F15CC-C803-30D1-8390-C8DCC5517D11"}
```

Success response contains `success`, `token`, `fresh`, and `user` with the observed fields (`id`, `name`, `email`, `hasLicense`, `licenseType`, `scope`, `licenseExpiresAt`, `deviceId`).

The first device to use a test key is bound to it in memory. A different device gets HTTP 403. Bindings reset when the Render instance restarts or sleeps.

### 3) Payload metadata
`GET /api/payload/dll-url?deviceId=...`

Requires `Authorization: Bearer <token>` from key-login. It returns the eight observed fields: `v`, `alg`, `kdf`, `salt`, `iv`, `ct`, `tag`, `exp`.

`ct` is AES-256-GCM ciphertext of a harmless JSON test fixture, with a 32-byte key derived using HKDF-SHA256. It is not a DLL or a production-compatible payload. The response is `Cache-Control: no-store`.

## Error behavior

- Invalid/missing credentials: 401
- Invalid device ID: 400
- Key bound to another device: 403
- Missing/invalid/expired JWT: 401
- Email-auth token used on payload route: 403
- Device ID mismatch: 403
- Unknown route: 404

## Important limitations

- Only the three routes shown in the supplied captures are implemented. No other routes can be inferred safely from those captures.
- Device bindings are in-memory; use a database if you need persistence across restarts.
- The mock payload uses its own secret and fixture. It cannot decrypt or reproduce another system's protected payload.
