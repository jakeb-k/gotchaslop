import type { ControlStopReason } from './types.js'

const CAPTCHA_MARKERS: ReadonlyArray<RegExp> = [
  /cf-turnstile/i,
  /challenges\.cloudflare\.com/i,
  /challenge-platform/i,
  /g-recaptcha/i,
  /recaptcha\/api\.js/i,
  /h-captcha/i,
  /hcaptcha\.com/i,
  /verify you are human/i,
  /checking if the site connection is secure/i,
]

const LOGIN_PATH_PATTERN = /(^|\/)(login|signin|sign-in|auth\/login|auth\/signin)(\/|$)/i

export interface PageControlCheckInput {
  targetUrl: string
  finalUrl: string | null
  html: string
  domText: string
  hasPasswordInput: boolean
}

export function detectHttpControlStop(statusCode: number | null): ControlStopReason | null {
  if (statusCode === 403) return 'http_403'
  if (statusCode === 429) return 'http_429'
  if (statusCode === 401) return 'login_wall'
  return null
}

export function detectPageControlStop(input: PageControlCheckInput): ControlStopReason | null {
  const hasCaptcha = CAPTCHA_MARKERS.some(
    (re) => re.test(input.html) || re.test(input.domText)
  )
  if (hasCaptcha) {
    return 'captcha_challenge'
  }

  if (!input.finalUrl || !input.hasPasswordInput) {
    return null
  }

  try {
    const targetParsed = new URL(input.targetUrl)
    const finalParsed = new URL(input.finalUrl)
    const redirectedToLogin =
      LOGIN_PATH_PATTERN.test(finalParsed.pathname) &&
      !LOGIN_PATH_PATTERN.test(targetParsed.pathname)
    return redirectedToLogin ? 'login_wall' : null
  } catch {
    return null
  }
}
