import type { SsrfProxyOptions, SsrfProxyServer } from '../network-guard/ssrf-proxy.js'

export type CollectorStatus =
  | 'ok'
  | 'incomplete_blocked_by_control'
  | 'blocked_by_ssrf'
  | 'error'

export type ControlStopReason =
  | 'http_403'
  | 'http_429'
  | 'captcha_challenge'
  | 'login_wall'

export interface NormalizedCookie {
  name: string
  value: string
  domain: string
  path: string
  httpOnly: boolean
  secure: boolean
  sameSite: string
}

export interface ThirdPartyRequestRecord {
  url: string
  resourceType: string
  method: string
  status: number | null
}

export interface NormalizedBlockedRequest {
  method: string
  url: string
  host: string
  port: number
  resolvedIp?: string
  reason: string
}

export interface ScriptChunkRecord {
  url: string
  status: number
  contentType: string | null
  body: string
  sourceMapUrl?: string
}

export interface SourceMapChunkRecord {
  url: string
  status: number
  body: string
}

export interface AxeViolationNode {
  target: string[]
  html: string
  failureSummary?: string
}

export interface AxeFinding {
  id: string
  impact: string | null
  description: string
  help: string
  helpUrl: string
  tags: string[]
  nodes: AxeViolationNode[]
}

export interface AxeRunnerOptions {
  runTags?: string[]
  maxNodesPerRule?: number
}

export interface CollectedEvidence {
  status: CollectorStatus
  controlReason?: ControlStopReason
  errorMessage?: string
  targetUrl: string
  finalUrl: string | null
  statusCode: number | null
  responseHeaders: Record<string, string>
  title: string | null
  renderedHtml: string | null
  domText: string | null
  scriptUrls: string[]
  sourceMapUrls: string[]
  scriptChunks: ScriptChunkRecord[]
  sourceMapChunks: SourceMapChunkRecord[]
  cookies: NormalizedCookie[]
  localStorage: Record<string, string>
  sessionStorage: Record<string, string>
  thirdPartyRequests: ThirdPartyRequestRecord[]
  blockedRequests: NormalizedBlockedRequest[]
  axeFindings: AxeFinding[]
}

export interface CollectorOptions {
  proxy?: SsrfProxyServer
  proxyOptions?: SsrfProxyOptions
  navigationTimeoutMs?: number
  settleWaitMs?: number
  runAxe?: boolean
  axeOptions?: AxeRunnerOptions
  collectSourceMaps?: boolean
  maxChunkBytes?: number
  maxChunks?: number
}
