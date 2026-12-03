import { BaseMail } from '@adonisjs/mail'
import { Redactor } from '@gotchaslop/audit-engine/redactor'

export interface ScanCompletedEmailInput {
  recipientEmail: string
  recipientName?: string | null
  scanExecutionId: string
  targetId: string
  targetLabel: string
  status: string
  jurisdiction: string
  dossierUrl: string
  countsByClassification: Record<string, number>
  countsBySeverity: Record<string, number>
  redactionServerKey?: string
}

export interface SecretFreeScanEmailPayload {
  to: string
  toName?: string
  subject: string
  text: string
  html: string
}

export interface ScanCompletedMailer {
  sendScanCompleted(input: ScanCompletedEmailInput): Promise<void>
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function formatCountsLines(counts: Record<string, number>): string {
  const entries = Object.entries(counts).sort(([a], [b]) => a.localeCompare(b))
  if (entries.length === 0) {
    return 'none'
  }
  return entries.map(([key, count]) => `${key}: ${count}`).join(', ')
}

function resolveRedactionKey(explicitKey?: string): string {
  return (
    explicitKey ??
    process.env.REDACTION_HMAC_KEY ??
    process.env.APP_KEY ??
    'gotchaslop-mail-redactor'
  )
}

/**
 * Build a strictly secret-free scan completion email payload, passing all dynamic
 * strings through Redactor as defense-in-depth so secrets, cookies, or tokens never leak.
 */
export function buildSecretFreeScanEmail(
  input: ScanCompletedEmailInput,
  redactor: Redactor = new Redactor()
): SecretFreeScanEmailPayload {
  const context = {
    targetId: input.targetId,
    serverKey: resolveRedactionKey(input.redactionServerKey),
  }

  const safeTargetLabel = redactor.redactString(input.targetLabel, context).text
  const safeDossierUrl = redactor.redactString(input.dossierUrl, context).text
  const safeStatus = redactor.redactString(input.status, context).text
  const safeJurisdiction = redactor.redactString(input.jurisdiction, context).text

  const classificationSummary = formatCountsLines(input.countsByClassification)
  const severitySummary = formatCountsLines(input.countsBySeverity)

  const rawSubject = `[GotchaSlop] Scan ${safeStatus}: ${safeTargetLabel}`
  const rawText = [
    `Scan Execution: ${input.scanExecutionId}`,
    `Target: ${safeTargetLabel}`,
    `Jurisdiction: ${safeJurisdiction}`,
    `Status: ${safeStatus}`,
    `Findings by classification: ${classificationSummary}`,
    `Findings by severity: ${severitySummary}`,
    `View dossier: ${safeDossierUrl}`,
  ].join('\n')

  const subject = redactor.redactString(rawSubject, context).text
  const text = redactor.redactString(rawText, context).text
  const rawHtml = [
    `<p><strong>GotchaSlop scan update</strong></p>`,
    `<ul>`,
    `<li><strong>Scan ID:</strong> ${escapeHtml(input.scanExecutionId)}</li>`,
    `<li><strong>Target:</strong> ${escapeHtml(safeTargetLabel)}</li>`,
    `<li><strong>Jurisdiction:</strong> ${escapeHtml(safeJurisdiction)}</li>`,
    `<li><strong>Status:</strong> ${escapeHtml(safeStatus)}</li>`,
    `<li><strong>By classification:</strong> ${escapeHtml(classificationSummary)}</li>`,
    `<li><strong>By severity:</strong> ${escapeHtml(severitySummary)}</li>`,
    `</ul>`,
    `<p><a href="${escapeHtml(safeDossierUrl)}">Open Scan Dossier</a></p>`,
  ].join('')
  const html = redactor.redactString(rawHtml, context).text

  return {
    to: input.recipientEmail,
    toName: input.recipientName ?? undefined,
    subject,
    text,
    html,
  }
}

/**
 * AdonisJS v7 BaseMail notification for scan completion (Contract C10).
 */
export class ScanCompletedNotification extends BaseMail {
  private readonly builtEmail: SecretFreeScanEmailPayload

  constructor(input: ScanCompletedEmailInput, redactor: Redactor = new Redactor()) {
    super()
    this.builtEmail = buildSecretFreeScanEmail(input, redactor)
    this.subject = this.builtEmail.subject
  }

  prepare(): void {
    if (this.builtEmail.toName) {
      this.message.to(this.builtEmail.to, this.builtEmail.toName)
    } else {
      this.message.to(this.builtEmail.to)
    }
    this.message.subject(this.builtEmail.subject)
    this.message.text(this.builtEmail.text)
    this.message.html(this.builtEmail.html)
  }
}

export class AdonisScanCompletedMailer implements ScanCompletedMailer {
  constructor(private readonly redactor: Redactor = new Redactor()) {}

  async sendScanCompleted(input: ScanCompletedEmailInput): Promise<void> {
    const { default: mail } = await import('@adonisjs/mail/services/main')
    await mail.send(new ScanCompletedNotification(input, this.redactor))
  }
}

export class InMemoryScanCompletedMailer implements ScanCompletedMailer {
  readonly sentEmails: SecretFreeScanEmailPayload[] = []

  constructor(private readonly redactor: Redactor = new Redactor()) {}

  async sendScanCompleted(input: ScanCompletedEmailInput): Promise<void> {
    this.sentEmails.push(buildSecretFreeScanEmail(input, this.redactor))
  }
}
