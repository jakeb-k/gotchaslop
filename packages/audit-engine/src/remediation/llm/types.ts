export interface LlmCompletionRequest {
  systemPrompt: string
  userPrompt: string
  codeSnippets?: readonly string[]
  extraSecretLiterals?: readonly string[]
  model?: string
  maxTokens?: number
  temperature?: number
  /**
   * Zero Data Retention flag. Must remain `false` (or omitted, which defaults to `false`).
   */
  store?: false
}

export interface LlmCompletionUsage {
  promptTokens: number
  completionTokens: number
}

export interface LlmCompletionResponse {
  content: string
  model: string
  store: false
  redactedInputCount: number
  usage?: LlmCompletionUsage
}

export interface LlmCompletionClient {
  complete(request: LlmCompletionRequest): Promise<LlmCompletionResponse>
}
