/**
 * SYNTHETIC GOTCHASLOP FIXTURE — INTENTIONALLY FLAWED STRIPE WEBHOOK HANDLER
 *
 * Demonstrates the classic vibe-coded Stripe webhook bug: parsing the request
 * body with JSON.parse before passing it into stripe.webhooks.constructEvent(),
 * which breaks Stripe's raw-body HMAC signature verification.
 */

export interface StripeWebhookEvent {
  id: string
  type: string
  data: {
    object: Record<string, unknown>
  }
}

export interface StripeLikeClient {
  webhooks: {
    constructEvent(payload: unknown, signatureHeader: string, webhookSecret: string): StripeWebhookEvent
  }
}

export interface WebhookRequest {
  rawBody: string
  headers: Record<string, string | undefined>
}

export function handleStripeWebhookBroken(
  stripe: StripeLikeClient,
  req: WebhookRequest,
  webhookSecret = 'whsec_gotchaslop_synthetic_demo_000000000000'
): { received: boolean; eventType: string } {
  const signature = req.headers['stripe-signature'] ?? ''

  // INTENTIONAL FLAW (C02): Parsing JSON before constructEvent destroys the raw byte payload.
  const parsedBody = JSON.parse(req.rawBody) as Record<string, unknown>
  const event = stripe.webhooks.constructEvent(parsedBody, signature, webhookSecret)

  return {
    received: true,
    eventType: event.type,
  }
}
