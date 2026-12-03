import http from 'node:http'
import https from 'node:https'
import type net from 'node:net'
import { pipeline } from 'node:stream'
import {
  type HarnessAllowlistEntry,
  type HarnessVerificationResult,
  signHarnessAllowlistToken,
  verifyHarnessAllowlistToken,
} from './harness-token.js'
import { isPublicIp, stripIpBracketsAndZone } from './ip-policy.js'
import {
  bridgeConnectTunnel,
  buildForwardHeaders,
  parseConnectAuthority,
  writeJsonBlock,
} from './proxy-transport.js'
import {
  createPinnedConnection,
  createPinnedLookup,
  defaultDnsLookup,
  type DnsLookupFn,
  type DnsLookupResult,
  resolveAndValidateTarget,
  type TargetResolverContext,
} from './target-resolver.js'

export {
  type DnsLookupFn,
  type DnsLookupResult,
  type HarnessAllowlistEntry,
  type HarnessVerificationResult,
  isPublicIp,
  signHarnessAllowlistToken,
  verifyHarnessAllowlistToken,
}

export interface BlockedRequestRecord {
  method: string
  url: string
  host: string
  port: number
  resolvedIp?: string
  reason: string
  timestamp: string
}

export interface AllowedConnectionRecord {
  method: string
  host: string
  port: number
  pinnedIp: string
  family: 4 | 6
  viaHarness: boolean
}

export interface SsrfProxyOptions {
  dnsLookup?: DnsLookupFn
  harnessToken?: string
  harnessSecret?: string
  connectTimeoutMs?: number
  requestTimeoutMs?: number
  now?: () => number
}

export class SsrfProxyServer {
  private readonly server: http.Server
  private readonly resolverCtx: TargetResolverContext
  private readonly connectTimeoutMs: number
  private readonly requestTimeoutMs: number
  private readonly blockedRequests: BlockedRequestRecord[] = []
  private readonly allowedConnections: AllowedConnectionRecord[] = []
  private readonly activeSockets = new Set<net.Socket>()
  private boundPort = 0

  constructor(options: SsrfProxyOptions = {}) {
    this.resolverCtx = {
      dnsLookup: options.dnsLookup ?? defaultDnsLookup,
      harnessResult: verifyHarnessAllowlistToken(
        options.harnessToken,
        options.harnessSecret,
        options.now ? options.now() : Date.now()
      ),
      now: options.now,
    }
    this.connectTimeoutMs = options.connectTimeoutMs ?? 10_000
    this.requestTimeoutMs = options.requestTimeoutMs ?? 15_000

    this.server = http.createServer((req, res) => {
      this.handleHttpRequest(req, res).catch((err) => {
        const message = err instanceof Error ? err.message : 'Unexpected proxy error'
        if (!res.headersSent && !res.destroyed) {
          writeJsonBlock(res, 502, 'proxy_error', message)
        } else if (!res.destroyed) {
          res.destroy()
        }
      })
    })
    this.server.on('connect', (req, clientSocket, head) => {
      const socket = clientSocket as net.Socket
      this.handleConnectRequest(req, socket, head).catch(() => {
        if (!socket.destroyed) {
          socket.destroy()
        }
      })
    })
    this.server.on('connection', (socket) => {
      this.activeSockets.add(socket)
      socket.on('close', () => {
        this.activeSockets.delete(socket)
      })
    })
  }

  get port(): number { return this.boundPort }
  get url(): string { return `http://127.0.0.1:${this.boundPort}` }
  get harnessStatus(): HarnessVerificationResult { return this.resolverCtx.harnessResult }
  getResolverContext(): TargetResolverContext { return this.resolverCtx }
  getBlockedRequests(): BlockedRequestRecord[] { return [...this.blockedRequests] }
  getAllowedConnections(): AllowedConnectionRecord[] { return [...this.allowedConnections] }

  clearLogs(): void {
    this.blockedRequests.length = 0
    this.allowedConnections.length = 0
  }

  async start(): Promise<{ host: string; port: number; url: string }> {
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject)
      this.server.listen(0, '127.0.0.1', () => {
        this.server.removeListener('error', reject)
        const addr = this.server.address()
        if (!addr || typeof addr === 'string') {
          reject(new Error('Failed to bind SSRF proxy to ephemeral TCP port'))
          return
        }
        this.boundPort = addr.port
        resolve()
      })
    })
    return { host: '127.0.0.1', port: this.boundPort, url: this.url }
  }

  async stop(): Promise<void> {
    for (const socket of this.activeSockets) {
      socket.destroy()
    }
    this.activeSockets.clear()
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve())
    })
  }

  private recordBlock(record: Omit<BlockedRequestRecord, 'timestamp'>): void {
    this.blockedRequests.push({ ...record, timestamp: new Date().toISOString() })
  }

  private async handleHttpRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const method = req.method ?? 'GET'
    const rawUrl = req.url ?? ''
    let parsedUrl: URL
    try {
      parsedUrl = new URL(rawUrl)
    } catch {
      this.recordBlock({ method, url: rawUrl, host: '', port: 0, reason: 'invalid_proxy_url' })
      writeJsonBlock(res, 400, 'ssrf_blocked', 'invalid_proxy_url')
      return
    }

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      const reason = `disallowed_scheme:${parsedUrl.protocol}`
      this.recordBlock({ method, url: rawUrl, host: parsedUrl.hostname, port: 0, reason })
      writeJsonBlock(res, 403, 'ssrf_blocked', reason)
      return
    }

    const hostname = stripIpBracketsAndZone(parsedUrl.hostname).toLowerCase()
    const port = parsedUrl.port ? Number(parsedUrl.port) : parsedUrl.protocol === 'https:' ? 443 : 80
    const validation = await resolveAndValidateTarget(hostname, port, this.resolverCtx)
    if (!validation.allowed || !validation.pinnedIp || !validation.family) {
      const reason = validation.reason ?? 'ssrf_blocked'
      this.recordBlock({ method, url: rawUrl, host: hostname, port, resolvedIp: validation.resolvedIp, reason })
      writeJsonBlock(res, 403, 'ssrf_blocked', reason)
      return
    }

    this.allowedConnections.push({
      method,
      host: hostname,
      port,
      pinnedIp: validation.pinnedIp,
      family: validation.family,
      viaHarness: Boolean(validation.viaHarness),
    })
    this.forwardHttpRequest(req, res, parsedUrl, {
      hostname,
      port,
      pinnedIp: validation.pinnedIp,
      pinnedFamily: validation.family,
    })
  }

  private forwardHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    parsedUrl: URL,
    target: { hostname: string; port: number; pinnedIp: string; pinnedFamily: 4 | 6 }
  ): void {
    const protocol = parsedUrl.protocol === 'https:' ? 'https:' : 'http:'
    const transport = protocol === 'https:' ? https : http
    const upstreamReq = transport.request(
      {
        host: target.hostname,
        port: target.port,
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method: req.method ?? 'GET',
        headers: buildForwardHeaders(req.headers),
        lookup: createPinnedLookup(target.pinnedIp, target.pinnedFamily),
        timeout: this.requestTimeoutMs,
        createConnection: () =>
          createPinnedConnection({
            protocol,
            hostname: target.hostname,
            port: target.port,
            pinnedIp: target.pinnedIp,
            pinnedFamily: target.pinnedFamily,
            connectTimeoutMs: this.connectTimeoutMs,
          }),
      },
      (upstreamRes) => {
        if (res.destroyed) {
          upstreamRes.destroy()
          return
        }
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers)
        pipeline(upstreamRes, res, () => {
          if (!upstreamRes.destroyed) {
            upstreamRes.destroy()
          }
        })
      }
    )

    upstreamReq.once('socket', (socket) => {
      socket.once('connect', () => {
        upstreamReq.setTimeout(this.requestTimeoutMs)
      })
    })
    upstreamReq.on('timeout', () => { upstreamReq.destroy(new Error('Upstream request timeout')) })
    upstreamReq.on('error', (err) => {
      if (!res.headersSent && !res.destroyed) {
        writeJsonBlock(res, 502, 'upstream_error', err.message)
      } else if (!res.destroyed) {
        res.destroy()
      }
    })
    req.on('aborted', () => { upstreamReq.destroy() })
    req.on('error', () => { upstreamReq.destroy() })
    res.on('close', () => { upstreamReq.destroy() })
    req.pipe(upstreamReq)
  }

  private async handleConnectRequest(
    req: http.IncomingMessage,
    clientSocket: net.Socket,
    head: Buffer
  ): Promise<void> {
    const rawTarget = req.url ?? ''
    const parsed = parseConnectAuthority(rawTarget)
    if (!parsed) {
      this.recordBlock({ method: 'CONNECT', url: rawTarget, host: '', port: 0, reason: 'invalid_connect_target' })
      clientSocket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
      return
    }

    const validation = await resolveAndValidateTarget(parsed.host, parsed.port, this.resolverCtx)
    if (!validation.allowed || !validation.pinnedIp || !validation.family) {
      const reason = validation.reason ?? 'ssrf_blocked'
      this.recordBlock({
        method: 'CONNECT',
        url: rawTarget,
        host: parsed.host,
        port: parsed.port,
        resolvedIp: validation.resolvedIp,
        reason,
      })
      clientSocket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSSRF Blocked: ${reason}\r\n`)
      return
    }

    this.allowedConnections.push({
      method: 'CONNECT',
      host: parsed.host.toLowerCase(),
      port: parsed.port,
      pinnedIp: validation.pinnedIp,
      family: validation.family,
      viaHarness: Boolean(validation.viaHarness),
    })
    bridgeConnectTunnel({
      clientSocket,
      head,
      pinnedIp: validation.pinnedIp,
      port: parsed.port,
      pinnedFamily: validation.family,
      connectTimeoutMs: this.connectTimeoutMs,
      activeSockets: this.activeSockets,
    })
  }
}
