# MARTYNE99 Editor — Auth Service

Authentication and credential-protection backend for the MARTYNE99 Editor platform.

## Stack

- Node.js 22+ and TypeScript
- Fastify 5
- PostgreSQL and Prisma
- Argon2id password hashing
- Signed JWT access tokens
- Opaque, rotating refresh tokens stored as SHA-256 hashes
- HTTP-only refresh-token cookies
- AES-256-GCM utility for encrypting third-party API credentials

## Current API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| POST | `/auth/register` | Create a user account |
| POST | `/auth/login` | Authenticate and issue an access token |
| POST | `/auth/refresh` | Rotate the refresh session and issue a new access token |
| POST | `/auth/logout` | Revoke the current refresh session |
| GET | `/auth/me` | Return the authenticated user's profile |

Protected routes use the Fastify `authenticate` pre-handler. The JWT includes the user's ID and role. Registration always creates a `USER`; never accept a role from public registration input.

## Run locally

Requirements: Node.js 22+, Docker, and npm.

1. Install dependencies:

   ```sh
   npm install
   ```

2. Create your environment file and generate secrets:

   ```sh
   cp .env.example .env
   openssl rand -hex 32
   openssl rand -base64 32
   ```

   Put a freshly generated secret in `JWT_ACCESS_SECRET` (at least 32 random bytes). Put the base64 output from the second command in `CREDENTIAL_ENCRYPTION_KEY`. Keep `.env` private and never commit it.

3. Start PostgreSQL:

   ```sh
   docker compose up -d db
   ```

4. Generate Prisma Client and apply the development migration:

   ```sh
   npm run db:generate
   npm run db:migrate
   ```

5. Start the API:

   ```sh
   npm run dev
   ```

The API listens on `http://localhost:3000`.

## Example requests

Register:

```sh
curl -X POST http://localhost:3000/auth/register \
  -H 'content-type: application/json' \
  -d '{"email":"user@example.com","password":"use-a-long-unique-password"}'
```

Login (save the refresh cookie):

```sh
curl -i -c cookies.txt -X POST http://localhost:3000/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"user@example.com","password":"use-a-long-unique-password"}'
```

Call a protected endpoint using the returned access token:

```sh
curl http://localhost:3000/auth/me \
  -H 'authorization: Bearer YOUR_ACCESS_TOKEN'
```

Refresh:

```sh
curl -b cookies.txt -c cookies.txt -X POST http://localhost:3000/auth/refresh
```

Logout:

```sh
curl -b cookies.txt -X POST http://localhost:3000/auth/logout
```

## Security notes before production

- Set `NODE_ENV=production`, `COOKIE_SECURE=true`, and use HTTPS.
- Use a managed secret store for JWT and credential-encryption keys. Do not reuse keys across environments.
- Restrict CORS to the exact editor origin and configure CSRF protection if browser clients use cookie-authenticated state-changing endpoints.
- Add email verification, password reset, MFA, account lockout/abuse controls, audit events, and session-management UI before broad public release.
- The AES-256-GCM helper is a building block; key rotation and access-control policy for credential retrieval still need to be implemented.
- Add integration tests and dependency/security scanning in CI before production deployment.

## Status

This repository contains the initial service scaffold and core authentication flows. It is not yet a complete production identity platform.
