import type { BuilderPlatformTarget } from '../types.js'

export const PLATFORM_DISPLAY_LABELS: Record<BuilderPlatformTarget, string> = {
  lovable: 'Lovable',
  bolt: 'Bolt.new',
  v0: 'v0',
  replit: 'Replit',
  cursor: 'Cursor',
  generic: 'Generic AI Builder',
}

export const SHARED_BUILDER_GUARDRAILS: readonly string[] = [
  'Do not break existing features, login/auth flows, database queries, or working routes.',
  'Preserve builder preview iframe compatibility: NEVER add X-Frame-Options: DENY; use X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin instead.',
  'Keep all API keys and secrets in server-only environment settings, never in client-side code or tracked .env files.',
]

const PLAIN_ENGLISH_DESCRIPTIONS = new Map<string, string>([
  [
    'repo-tracked-env-secrets',
    'A real .env file with API keys or secrets was committed into your repository history so anyone with repo access can read it.',
  ],
  [
    'repo-gitignore-missing-env',
    'Your .gitignore file does not ignore .env files yet, which makes it easy to accidentally commit secret keys.',
  ],
  [
    'repo-dynamic-google-fonts',
    'Your app loads fonts directly from fonts.googleapis.com, which sends visitor IP addresses and browser headers to Google on every page load.',
  ],
  [
    'repo-missing-safe-security-headers',
    'Your app is missing baseline browser safety headers (X-Content-Type-Options: nosniff and Referrer-Policy).',
  ],
  [
    'repo-unsafe-x-frame-options-deny',
    'Your config sets X-Frame-Options: DENY, which blocks your AI builder preview iframe from rendering your app.',
  ],
  [
    'runtime-sec-http-headers-cors',
    'Your live app response is missing defensive HTTP headers or allows overly broad cross-origin requests with credentials.',
  ],
  [
    'repo-supabase-rls-missing',
    'One or more Supabase tables do not have Row Level Security (RLS) enabled, leaving table rows exposed through the public Supabase key.',
  ],
  [
    'repo-supabase-rls-permissive-policy',
    'A Supabase RLS policy uses an always-true rule (USING (true) or WITH CHECK (true)), allowing unrestricted access.',
  ],
  [
    'repo-firebase-open-rules',
    'Your firestore.rules file permits unauthenticated public reads or writes without checking request.auth.',
  ],
  [
    'repo-stripe-construct-event-raw-body',
    'Your Stripe webhook parses the request as JSON before calling stripe.webhooks.constructEvent, which breaks signature verification.',
  ],
  [
    'au-sec-client-secret-leak',
    'A private API key, service-role token, or readable source map was exposed in browser-visible JavaScript.',
  ],
  [
    'au-sec-storage-cookie-hygiene',
    'Sensitive tokens or personal details are stored in browser localStorage/sessionStorage or cookies missing HttpOnly/Secure/SameSite flags.',
  ],
  [
    'runtime-a11y-axe-triage',
    'Automated accessibility checks found DOM elements missing labels, contrast, or semantic structure.',
  ],
])

export function getPlainEnglishProblem(ruleId: string, redactedSummary: string): string {
  return PLAIN_ENGLISH_DESCRIPTIONS.get(ruleId) ?? redactedSummary
}

interface PlatformRuleGuide {
  secrets: string[]
  fonts: string[]
  headers: string[]
  supabase: string[]
  firebase: string[]
  stripe: string[]
  disclosure: string[]
  general: string[]
}

const PLATFORM_GUIDES: Record<BuilderPlatformTarget, PlatformRuleGuide> = {
  lovable: {
    secrets: [
      'Remove tracked .env files from git and add .env and .env.* to .gitignore.',
      'Move secret keys into Lovable Project Settings -> Environment Variables / Supabase Edge Function Secrets.',
    ],
    fonts: [
      'Install the @fontsource package (for example @fontsource/inter) and import it in src/main.tsx.',
      'Remove the external fonts.googleapis.com link tag from index.html.',
    ],
    headers: [
      'Add X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin in your hosting config (vercel.json or netlify.toml) or server middleware.',
      'Keep Lovable preview working by omitting X-Frame-Options: DENY.',
    ],
    supabase: [
      'Create a new SQL migration in supabase/migrations/ (or run it in Lovable Cloud / Supabase SQL Editor) enabling ALTER TABLE ... ENABLE ROW LEVEL SECURITY.',
      'Add explicit CREATE POLICY rules scoped to auth.uid() = user_id (or service_role for admin tables) and test all user flows.',
    ],
    firebase: [
      'Update firestore.rules so every collection requires request.auth != null and checks ownership before allowing reads or writes.',
    ],
    stripe: [
      'Move Stripe webhook signature verification into a Supabase Edge Function or raw-body endpoint reading request.text() before calling stripe.webhooks.constructEvent.',
    ],
    disclosure: [
      'Add a /privacy page and footer link listing the actual data, cookies, and third-party tools your Lovable app uses.',
    ],
    general: [
      'Apply the targeted fix inside your Lovable project files while keeping existing pages and preview rendering intact.',
    ],
  },
  bolt: {
    secrets: [
      'Delete the tracked .env file from git and add .env / .env.* patterns to .gitignore.',
      'Store real keys in Bolt.new environment settings or your deployment host dashboard instead of the repo.',
    ],
    fonts: [
      'Install @fontsource/<font-name> in package.json and import it inside your Vite entry file.',
      'Delete the fonts.googleapis.com stylesheet link from index.html.',
    ],
    headers: [
      'Configure X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin in netlify.toml, vercel.json, or Vite server headers.',
      'Do NOT set X-Frame-Options: DENY so the Bolt.new WebContainer preview continues rendering.',
    ],
    supabase: [
      'Add a migration under supabase/migrations/*.sql with ENABLE ROW LEVEL SECURITY and least-privilege auth.uid() policies.',
    ],
    firebase: [
      'Restrict firestore.rules to authenticated users (request.auth != null) and document ownership checks.',
    ],
    stripe: [
      'Use express.raw({ type: "application/json" }) or raw request bytes exclusively on the Stripe webhook route before constructEvent.',
    ],
    disclosure: [
      'Add a clear /privacy page and footer link summarizing the tools and data inputs your app collects.',
    ],
    general: [
      'Update the flagged Vite/Bolt files carefully and confirm the Bolt preview still boots cleanly.',
    ],
  },
  v0: {
    secrets: [
      'Remove tracked .env files, add .env* to .gitignore, and move secrets into Vercel Environment Variables.',
      'Ensure secret variables do NOT start with NEXT_PUBLIC_ so Next.js keeps them server-only.',
    ],
    fonts: [
      'Switch from fonts.googleapis.com links to next/font/google or next/font/local inside app/layout.tsx so Next.js self-hosts the font files.',
    ],
    headers: [
      'Add async headers() in next.config.ts (or next.config.mjs) setting X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin.',
      'Avoid X-Frame-Options: DENY so v0 preview embeds keep working.',
    ],
    supabase: [
      'Add a SQL migration in supabase/migrations/ enabling ROW LEVEL SECURITY and scoped policies for authenticated users.',
    ],
    firebase: [
      'Tighten firestore.rules to require request.auth != null and matching document ownership.',
    ],
    stripe: [
      'In your Next.js App Router route handler (app/api/webhooks/stripe/route.ts), read const rawBody = await request.text() and pass rawBody directly to constructEvent.',
    ],
    disclosure: [
      'Create app/privacy/page.tsx and link it from your layout footer with factual disclosures of your app data practices.',
    ],
    general: [
      'Apply the fix in your Next.js App Router files and verify server vs. client component boundaries.',
    ],
  },
  replit: {
    secrets: [
      'Delete the tracked .env file and add .env / .env.* to .gitignore.',
      'Open the Replit Secrets panel (Tools -> Secrets / Lock icon) and store every credential there instead of in .env files.',
    ],
    fonts: [
      'Install @fontsource/<font-name> (or self-host static font assets) and remove the fonts.googleapis.com link tag.',
    ],
    headers: [
      'Add Express or static response middleware setting X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin.',
      'Do NOT set X-Frame-Options: DENY so the Replit Webview preview pane continues loading.',
    ],
    supabase: [
      'Add ENABLE ROW LEVEL SECURITY and explicit auth.uid() policies in supabase/migrations/*.sql.',
    ],
    firebase: [
      'Update firestore.rules to replace open allow rules with authenticated, owner-scoped checks.',
    ],
    stripe: [
      'Mount express.raw({ type: "application/json" }) on your Stripe webhook route BEFORE app.use(express.json()) so constructEvent receives the raw Buffer.',
    ],
    disclosure: [
      'Add a /privacy route and footer link describing the real data and third-party services your Replit app uses.',
    ],
    general: [
      'Update the flagged files using Replit Agent while keeping Replit Secrets and the Webview preview intact.',
    ],
  },
  cursor: {
    secrets: [
      'Run `git rm --cached .env` (and any tracked .env.* files), and add `.env` and `.env.*` (with `!.env.example`) to `.gitignore`.',
      'Move secrets to local untracked `.env.local` and your production hosting environment dashboard.',
    ],
    fonts: [
      'Replace external `fonts.googleapis.com` links with `@fontsource/*` (Vite/React) or `next/font` (Next.js) so fonts are self-hosted.',
    ],
    headers: [
      'Configure `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin` in your server middleware or `next.config`/`vercel.json`.',
      'Omit `X-Frame-Options: DENY` unless intentionally disabling preview iframes.',
    ],
    supabase: [
      'Add a new migration in `supabase/migrations/` with `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` and least-privilege `CREATE POLICY` statements.',
    ],
    firebase: [
      'Edit `firestore.rules` to remove `if true` / `request.auth == null` and enforce `request.auth != null` ownership rules.',
    ],
    stripe: [
      'Refactor the Stripe webhook handler to read raw bytes (`express.raw({ type: "application/json" })` or `await request.text()`) before `stripe.webhooks.constructEvent`.',
    ],
    disclosure: [
      'Add a `/privacy` page and footer link summarizing observed data collection, cookies, and third-party services for human/legal review.',
    ],
    general: [
      'Apply a minimal, focused edit to the flagged file and run your local test suite.',
    ],
  },
  generic: {
    secrets: [
      'Remove tracked .env files from git history/tree, update .gitignore to exclude .env*, and store secrets in your host environment settings.',
    ],
    fonts: [
      'Self-host fonts with @fontsource or next/font instead of loading external fonts.googleapis.com stylesheets.',
    ],
    headers: [
      'Set X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin without adding X-Frame-Options: DENY.',
    ],
    supabase: [
      'Enable Row Level Security on all public tables in supabase/migrations/*.sql and add scoped policies.',
    ],
    firebase: [
      'Update firestore.rules to require authenticated access (request.auth != null) and document ownership.',
    ],
    stripe: [
      'Pass the unparsed raw request body to stripe.webhooks.constructEvent before any JSON parsing middleware runs.',
    ],
    disclosure: [
      'Add a visible /privacy link and factual disclosure page reviewed by a human or lawyer.',
    ],
    general: [
      'Apply a scoped fix to the flagged location and verify existing features continue working.',
    ],
  },
}

const CATEGORY_MATCHERS: ReadonlyArray<readonly [RegExp, keyof PlatformRuleGuide]> = [
  [/^(?:repo-tracked-env-secrets|repo-gitignore-missing-env|au-sec-client-secret-leak)$/, 'secrets'],
  [/^repo-dynamic-google-fonts$/, 'fonts'],
  [/headers|x-frame-options/, 'headers'],
  [/supabase-rls/, 'supabase'],
  [/firebase/, 'firebase'],
  [/stripe-construct-event/, 'stripe'],
  [/privacy|caloppa|ccpa|acl|ftc|spam-act|coppa/, 'disclosure'],
]

function selectGuideCategory(ruleId: string): keyof PlatformRuleGuide {
  const hit = CATEGORY_MATCHERS.find(([pattern]) => pattern.test(ruleId))
  return hit ? hit[1] : 'general'
}

export function getPlatformStepsForRule(
  platform: BuilderPlatformTarget,
  ruleId: string
): string[] {
  const guide = PLATFORM_GUIDES[platform]
  const category = selectGuideCategory(ruleId)
  return [...guide[category]]
}
