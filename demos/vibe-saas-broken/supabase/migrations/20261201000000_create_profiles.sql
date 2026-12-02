-- SYNTHETIC GOTCHASLOP FIXTURE MIGRATION
-- Intentionally leaves public tables unprotected (no RLS enabled or policies defined)
-- to simulate the classic vibe-coded Supabase exposure (CVE-2025-48757 / linter 0013).

CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY,
  email text NOT NULL UNIQUE,
  full_name text,
  plan text NOT NULL DEFAULT 'pro_annual',
  internal_api_token text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.billing_records (
  id uuid PRIMARY KEY,
  profile_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  stripe_customer_id text NOT NULL,
  amount_cents integer NOT NULL,
  currency text NOT NULL DEFAULT 'AUD',
  status text NOT NULL DEFAULT 'paid',
  created_at timestamptz NOT NULL DEFAULT now()
);
