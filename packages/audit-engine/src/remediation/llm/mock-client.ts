import type {
  LlmCompletionClient,
  LlmCompletionRequest,
  LlmCompletionResponse,
} from './types.js'

export interface MockLlmCompletionClientOptions {
  model?: string
  defaultContent?: string
  responder?: (request: LlmCompletionRequest) => string | Promise<string>
}

/**
 * Deterministic mock LLM client for offline CI and unit tests.
 */
export class MockLlmCompletionClient implements LlmCompletionClient {
  readonly recordedRequests: LlmCompletionRequest[] = []
  private readonly model: string
  private readonly defaultContent: string
  private readonly responder?: (request: LlmCompletionRequest) => string | Promise<string>

  constructor(options: MockLlmCompletionClientOptions = {}) {
    this.model = options.model ?? 'mock-zdr-remediation-v1'
    this.defaultContent =
      options.defaultContent ??
      'Plain-English review summary: address the observed configuration or disclosure signal and run verification tests.'
    this.responder = options.responder
  }

  async complete(request: LlmCompletionRequest): Promise<LlmCompletionResponse> {
    const rawStore = (request as { store?: unknown }).store
    if (rawStore !== undefined && rawStore !== false) {
      throw new Error('MockLlmCompletionClient rejected non-ZDR request: store must be false.')
    }

    this.recordedRequests.push({
      ...request,
      ...(request.codeSnippets ? { codeSnippets: [...request.codeSnippets] } : {}),
      store: false,
    })

    const content = this.responder ? await this.responder(request) : this.defaultContent
    return {
      content,
      model: request.model ?? this.model,
      store: false,
      redactedInputCount: 0,
      usage: {
        promptTokens: request.systemPrompt.length + request.userPrompt.length,
        completionTokens: content.length,
      },
    }
  }
}
