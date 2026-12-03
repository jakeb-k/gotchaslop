# GotchaSlop

**UI-first, zero-pipeline "Sonar for vibe-coders."**

Developer SAST tools like SonarQube are built for engineering teams who set up CI/CD pipelines, maintain YAML configs, and triage code smells in an IDE. **GotchaSlop** is built for non-technical and low-technical AI/"vibe-code" founders (Lovable, Bolt.new, v0, Replit, Cursor) who have **no CI/CD pipeline, no CLI workflow, and no DevSecOps team**.

Connect a live URL and click through a 3-step browser GitHub wizard (zero CLI, zero PATs, zero pipeline setup). GotchaSlop runs a deterministic live Playwright browser audit alongside optional static repository inspection, flags concrete security, client-storage, BaaS/webhook, and jurisdictional privacy/consumer-disclosure flaws (AU federal POC + US federal / California), and outputs:
- **Plain-English dossiers** with evidence-graded verdicts (`observed_fact`, `conditional_signal`, `cannot_determine`)
- **Copy-paste AI builder prompts** tailored to Lovable, Bolt.new, v0, Replit, and Cursor
- **Confidence- and risk-scored 1-click Fix PRs** bundled with adaptive regression tests and post-fix rerun regression detection

## Workspaces

Lean 2-workspace TypeScript pnpm monorepo:

- `apps/web` (`@gotchaslop/web`) — **AdonisJS v7** web app (`@adonisjs/inertia` v5 React/TS, Lucid PostgreSQL ORM, `@adonisjs/auth`, `@adonisjs/ally`, `@adonisjs/mail`, `@adonisjs/limiter`, Vite 8, `@poppinss/ts-exec`) and `node ace audit:work` background worker behind a plug-and-play `AuditQueueDriver` (`DatabaseQueueDriver` `SKIP LOCKED` default).
- `packages/audit-engine` (`@gotchaslop/audit-engine`) — Stateless, pure-TypeScript audit engine (IP-pinning SSRF guard, Playwright + `axe-core` collector, AU/US jurisdiction rules, multi-platform static repo analyzer, Fix PR + adaptive regression-test generator) and zero-Playwright `@gotchaslop/audit-engine/redactor` subpath (zero `@adonisjs/*` or database dependencies).
- `demos/*` — Containerised showcase targets (`demos/vibe-saas-broken`) and disposable sandbox Git fixtures.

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
