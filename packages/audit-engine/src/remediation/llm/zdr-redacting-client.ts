import { Redactor, type RedactionContext } from '../../redactor/index.js'
import { assertValidRedactionContext, redactAndVerifyText } from '../redaction-helper.js'
import { assertNoBannedWordingText } from '../wording.js'
import type {
  LlmCompletionClient,
  LlmCompletionRequest,
  LlmCompletionResponse,
} from './types.js'

export interface ZdrRedactingLlmClientOptions {
  innerClient: LlmCompletionClient
  redactionContext: RedactionContext
  redactor?: Redactor
}

function assertZdrStoreFalse(request: LlmCompletionRequest): void {
  const rawStore = (request as { store?: unknown }).store
  if (rawStore !== undefined && rawStore !== false) {
    throw new Error(
      'ZDR policy violation: LlmCompletionRequest.store must be false; disabling ZDR is prohibited.'
    )
  }
}

/**
 * Enforces C09 pre-LLM secret redaction, fail-closed post-redaction verification,
 * `store: false` Zero Data Retention, and non-overclaim output wording checks.
 */
export class ZdrRedactingLlmClient implements LlmCompletionClient {
  private readonly innerClient: LlmCompletionClient
  private readonly redactionContext: Readonly<RedactionContext>
  private readonly redactor: Redactor
  private readonly verifierRedactor = new Redactor()

  constructor(options: ZdrRedactingLlmClientOptions) {
    assertValidRedactionContext(options.redactionContext, 'ZdrRedactingLlmClient')
    this.innerClient = options.innerClient
    this.redactionContext = Object.freeze({
      targetId: options.redactionContext.targetId,
      serverKey: options.redactionContext.serverKey,
    })
    this.redactor = options.redactor ?? new Redactor()
  }

  async complete(request: LlmCompletionRequest): Promise<LlmCompletionResponse> {
    assertValidRedactionContext(this.redactionContext, 'ZdrRedactingLlmClient')
    assertZdrStoreFalse(request)

    const extraLiterals = request.extraSecretLiterals ?? []
    const sysRes = redactAndVerifyText({
      input: request.systemPrompt,
      redactor: this.redactor,
      verifierRedactor: this.verifierRedactor,
      context: this.redactionContext,
      extraLiterals,
      callerLabel: 'Pre-LLM redaction gate',
    })
    const userRes = redactAndVerifyText({
      input: request.userPrompt,
      redactor: this.redactor,
      verifierRedactor: this.verifierRedactor,
      context: this.redactionContext,
      extraLiterals,
      callerLabel: 'Pre-LLM redaction gate',
    })

    let snippetRedactions = 0
    const scrubbedSnippets = request.codeSnippets?.map((snippet) => {
      const res = redactAndVerifyText({
        input: snippet,
        redactor: this.redactor,
        verifierRedactor: this.verifierRedactor,
        context: this.redactionContext,
        extraLiterals,
        callerLabel: 'Pre-LLM redaction gate',
      })
      snippetRedactions += res.redactedCount
      return res.text
    })

    const totalRedacted = sysRes.redactedCount + userRes.redactedCount + snippetRedactions
    const safeRequest: LlmCompletionRequest = {
      systemPrompt: sysRes.text,
      userPrompt: userRes.text,
      ...(scrubbedSnippets ? { codeSnippets: scrubbedSnippets } : {}),
      ...(request.model ? { model: request.model } : {}),
      ...(request.maxTokens !== undefined ? { maxTokens: request.maxTokens } : {}),
      ...(request.temperature !== undefined ? { temperature: request.temperature } : {}),
      store: false,
    }

    const response = await this.innerClient.complete(safeRequest)
    if ((response as { store?: unknown }).store !== false) {
      throw new Error(
        'ZDR policy violation: inner LLM client returned a response without store === false.'
      )
    }
    assertNoBannedWordingText(response.content, 'llm_completion_output')

    return {
      ...response,
      store: false,
      redactedInputCount: totalRedacted,
    }
  }
}
