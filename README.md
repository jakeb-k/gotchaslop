# GotchaSlop

Asynchronous web-application compliance, security-hygiene, and Fix-PR platform built as a lean 2-workspace TypeScript pnpm monorepo.

## Workspaces

- `apps/web` (`@gotchaslop/web`) — AdonisJS v7 web app (Lucid ORM, Inertia/React, Auth, Ally, Mail, Limiter) and `node ace audit:work` background worker behind a plug-and-play `AuditQueueDriver`.
- `packages/audit-engine` (`@gotchaslop/audit-engine`) — Stateless, pure-TypeScript audit engine and zero-Playwright `@gotchaslop/audit-engine/redactor` subpath (zero `@adonisjs/*` or database dependencies).
- `demos/*` — Containerised showcase targets and disposable sandbox fixtures.

## Quick start

```bash
cp .env.example .env
pnpm install
docker compose --env-file .env -f infra/dev/docker-compose.yml -f infra/dev/demos/docker-compose.yml up -d --build
node infra/dev/demos/seed-sandbox-git.mjs --remote http://127.0.0.1:8088/vibe-saas-broken.git
pnpm run check:boundaries
pnpm run typecheck
pnpm run lint
pnpm run build
pnpm run test
```

## Development servers

```bash
pnpm run dev:web
pnpm run dev:worker
```
