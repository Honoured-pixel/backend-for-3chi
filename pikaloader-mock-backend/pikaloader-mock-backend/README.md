# API Protocol Mock (Render)

A test-only Express service implementing the three observed route shapes. It uses synthetic credentials and returns placeholder payload metadata; it does not connect to or impersonate any third-party service and does not provide a working DLL.

## Deploy to Render

1. Push this folder to a new Git repository.
2. In Render, choose **New > Web Service** and connect the repository.
3. Render detects `render.yaml`. Set `DEMO_PASSWORD` and `DEMO_LICENSE_KEY` in the service environment.
4. Deploy. The service listens on Render's `PORT`.

Set `JWT_SECRET` to a private random value of at least 32 characters if you are not using Render's generated value.

## Test credentials

Configure these as Render environment variables:
- `DEMO_EMAIL` (default: `demo@example.test`)
- `DEMO_PASSWORD` (required for your own deployment; choose a test-only value)
- `DEMO_LICENSE_KEY` (required; choose a test-only value)

Never use real customer credentials, real license keys, copied bearer tokens, or production secrets.

## Routes

### `POST /api/auth/login`
JSON body:
```json
{"email":"demo@example.test","password":"YOUR_TEST_PASSWORD"}
```
Returns the observed `{ "success": true, "user": ... }` shape and sets an HTTP-only `token` cookie.

### `POST /api/auth/key-login`
JSON body:
```json
{"key":"YOUR_TEST_LICENSE_KEY","deviceId":"180F15CC-C803-30D1-8390-C8DCC5517D11"}
```
Returns `{ success, token, fresh, user }`. The test key is bound to the first device ID used (in-memory; resets on restart).

### `GET /api/payload/dll-url?deviceId=...`
Requires `Authorization: Bearer <token>`. Returns the same outer encryption-metadata fields, but `ct` and `tag` are deliberately nonfunctional placeholders.

## Limitations

- Demo users and device bindings are in memory and reset on restart.
- This is an integration mock, not a production identity, licensing, or payload-delivery system.
- Do not deploy it as a replacement for a service you do not own or administer.
