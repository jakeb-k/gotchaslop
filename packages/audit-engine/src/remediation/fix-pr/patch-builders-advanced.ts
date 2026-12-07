import type { AppFrameworkStack, RepoFileEntry } from '../../repo-analyzer/types.js'
import type { BuilderPlatformTarget } from '../types.js'
import type { FixPrFilePatch } from './types.js'

function extractTableIdentifier(location: string): string {
  const hashIndex = location.indexOf('#')
  if (hashIndex >= 0) {
    const candidate = location.slice(hashIndex + 1).trim()
    if (/^[a-zA-Z_][\w$]*(?:\.[a-zA-Z_][\w$]*)?$/.test(candidate)) {
      return candidate
    }
  }
  return 'public.app_records'
}

function findRepoFile(
  files: readonly RepoFileEntry[] | undefined,
  path: string
): RepoFileEntry | undefined {
  return files?.find((f) => f.path === path)
}

function isUrlLike(location: string): boolean {
  return /^https?:\/\//i.test(location.trim())
}

function buildNextStripeRawBodyPatch(
  cleanLocation: string,
  files?: readonly RepoFileEntry[]
): FixPrFilePatch {
  const candidatePath =
    cleanLocation && /\.(ts|js|mjs)$/.test(cleanLocation)
      ? cleanLocation
      : 'app/api/webhooks/stripe/route.ts'
  const existingFile = findRepoFile(files, candidatePath)
  const isExistingNonEmpty = Boolean(existingFile && existingFile.content.trim().length > 0)

  if (isExistingNonEmpty) {
    const helperPath = 'lib/gotchaslop-stripe-raw-body.ts'
    return {
      path: helperPath,
      mode: 'upsert',
      content: [
        `// Non-destructive companion helper: call verifyStripeWebhookRequest(request) from ${candidatePath}.`,
        `import Stripe from 'stripe'`,
        '',
        `const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? '')`,
        '',
        `export async function verifyStripeWebhookRequest(request: Request): Promise<Stripe.Event> {`,
        `  const signature = request.headers.get('stripe-signature') ?? ''`,
        `  const rawBody = await request.text()`,
        `  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET ?? ''`,
        `  return stripe.webhooks.constructEvent(rawBody, signature, webhookSecret)`,
        `}`,
        '',
      ].join('\n'),
      sha: undefined,
      description: `Add non-destructive raw-body Stripe webhook helper in ${helperPath} without overwriting ${candidatePath}.`,
    }
  }

  return {
    path: candidatePath,
    mode: 'upsert',
    content: [
      `import Stripe from 'stripe'`,
      '',
      `const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? '')`,
      '',
      `export async function POST(request: Request): Promise<Response> {`,
      `  const signature = request.headers.get('stripe-signature') ?? ''`,
      `  const rawBody = await request.text()`,
      `  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET ?? ''`,
      `  const event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret)`,
      `  return Response.json({ received: true, type: event.type })`,
      `}`,
      '',
    ].join('\n'),
    sha: undefined,
    description: `Read raw request text via await request.text() before stripe.webhooks.constructEvent in ${candidatePath}.`,
  }
}

function buildExpressStripeRawBodyPatch(
  cleanLocation: string,
  files?: readonly RepoFileEntry[]
): FixPrFilePatch {
  const candidatePath =
    cleanLocation && /\.(ts|js|mjs)$/.test(cleanLocation)
      ? cleanLocation
      : 'src/routes/stripe-webhook.ts'
  const existingFile = findRepoFile(files, candidatePath)
  const isExistingNonEmpty = Boolean(existingFile && existingFile.content.trim().length > 0)

  if (isExistingNonEmpty) {
    const helperPath = 'src/middleware/gotchaslop-stripe-raw-body.ts'
    return {
      path: helperPath,
      mode: 'upsert',
      content: [
        `// Non-destructive companion helper: mount stripeRawBodyMiddleware before constructEvent in ${candidatePath}.`,
        `import express, { type Request } from 'express'`,
        `import Stripe from 'stripe'`,
        '',
        `const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? '')`,
        `export const stripeRawBodyMiddleware = express.raw({ type: 'application/json' })`,
        '',
        `export function verifyStripeExpressWebhook(req: Request): Stripe.Event {`,
        `  const signature = req.header('stripe-signature') ?? ''`,
        `  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET ?? ''`,
        `  return stripe.webhooks.constructEvent(req.body as Buffer, signature, webhookSecret)`,
        `}`,
        '',
      ].join('\n'),
      sha: undefined,
      description: `Add non-destructive express.raw Stripe webhook helper in ${helperPath} without overwriting ${candidatePath}.`,
    }
  }

  return {
    path: candidatePath,
    mode: 'upsert',
    content: [
      `import express, { type Request, type Response } from 'express'`,
      `import Stripe from 'stripe'`,
      '',
      `const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? '')`,
      `export const stripeWebhookRouter = express.Router()`,
      '',
      `stripeWebhookRouter.post(`,
      `  '/webhooks/stripe',`,
      `  express.raw({ type: 'application/json' }),`,
      `  (req: Request, res: Response) => {`,
      `    const signature = req.header('stripe-signature') ?? ''`,
      `    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET ?? ''`,
      `    const event = stripe.webhooks.constructEvent(req.body as Buffer, signature, webhookSecret)`,
      `    res.status(200).json({ received: true, type: event.type })`,
      `  }`,
      `)`,
      '',
    ].join('\n'),
    sha: undefined,
    description: `Mount express.raw({ type: 'application/json' }) before stripe.webhooks.constructEvent in ${candidatePath}.`,
  }
}

export function buildStripeRawBodyPatches(params: {
  location: string
  framework: AppFrameworkStack
  platform: BuilderPlatformTarget
  files?: readonly RepoFileEntry[]
}): FixPrFilePatch[] {
  const cleanLocation = isUrlLike(params.location) ? '' : params.location
  const isNextRoute =
    params.framework === 'nextjs' ||
    params.platform === 'v0' ||
    /route\.(ts|js|mjs)$/i.test(cleanLocation)

  return [
    isNextRoute
      ? buildNextStripeRawBodyPatch(cleanLocation, params.files)
      : buildExpressStripeRawBodyPatch(cleanLocation, params.files),
  ]
}

export function buildSupabaseRlsDraftPatches(
  ruleId: string,
  location: string
): FixPrFilePatch[] {
  const tableName = extractTableIdentifier(location)
  const safeSlug = tableName.replace(/[^a-z0-9_]/gi, '_').toLowerCase()

  if (ruleId === 'repo-supabase-rls-permissive-policy') {
    return [
      {
        path: `supabase/migrations/20260101000001_gotchaslop_tighten_rls_${safeSlug}_draft.sql`,
        mode: 'upsert',
        content: [
          `-- DRAFT MIGRATION: Manual review required before merging.`,
          `-- Replace permissive USING (true) / WITH CHECK (true) policies with tenant-scoped predicates.`,
          `ALTER TABLE ${tableName} ENABLE ROW LEVEL SECURITY;`,
          ``,
          `-- Example scoped authenticated policy (verify user_id / tenant column before applying):`,
          `-- DROP POLICY IF EXISTS "allow_all" ON ${tableName};`,
          `-- CREATE POLICY "authenticated_owner_access" ON ${tableName}`,
          `--   FOR ALL TO authenticated`,
          `--   USING (auth.uid() = user_id)`,
          `--   WITH CHECK (auth.uid() = user_id);`,
          '',
        ].join('\n'),
        sha: undefined,
        description: `Draft SQL migration template to replace permissive RLS policies on ${tableName} (manual review required).`,
      },
    ]
  }

  return [
    {
      path: `supabase/migrations/20260101000000_gotchaslop_enable_rls_${safeSlug}_draft.sql`,
      mode: 'upsert',
      content: [
        `-- DRAFT MIGRATION: Manual review required before merging.`,
        `-- Enabling RLS without matching policies will block client queries until policies are verified.`,
        `ALTER TABLE ${tableName} ENABLE ROW LEVEL SECURITY;`,
        ``,
        `-- Example owner-scoped policy (adjust column name and operations for your schema):`,
        `CREATE POLICY "authenticated_read_own" ON ${tableName}`,
        `  FOR SELECT TO authenticated`,
        `  USING (auth.uid() = user_id);`,
        '',
      ].join('\n'),
      sha: undefined,
      description: `Draft SQL migration enabling ROW LEVEL SECURITY on ${tableName} with starter auth.uid() policy (manual review required).`,
    },
  ]
}

export function buildFirebaseRulesDraftPatches(location: string): FixPrFilePatch[] {
  const rulesPath = location && location.endsWith('firestore.rules') ? location : 'firestore.rules'
  return [
    {
      path: rulesPath,
      mode: 'upsert',
      content: [
        `// DRAFT RULES: Manual review required before deploying to Firebase.`,
        `rules_version = '2';`,
        `service cloud.firestore {`,
        `  match /databases/{database}/documents {`,
        `    match /users/{userId}/{document=**} {`,
        `      allow read, write: if request.auth != null && request.auth.uid == userId;`,
        `    }`,
        `  }`,
        `}`,
        '',
      ].join('\n'),
      sha: undefined,
      description: `Draft firestore.rules restricting reads and writes to authenticated document owners (manual review required).`,
    },
  ]
}
