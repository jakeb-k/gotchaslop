import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import {
  type HarnessAllowlistEntry,
  type HarnessVerificationResult,
  isPublicIp,
  signHarnessAllowlistToken,
  stripIpBracketsAndZone,
  verifyHarnessAllowlistToken,
} from './ip-policy.js';

export {
  type HarnessAllowlistEntry,
  type HarnessVerificationResult,
  isPublicIp,
  signHarnessAllowlistToken,
  verifyHarnessAllowlistToken,
};

export interface DnsLookupResult {
  address: string;
  family: 4 | 6;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsLookupResult[]>;

export interface BlockedRequestRecord {
  method: string;
  url: string;
  host: string;
  port: number;
  resolvedIp?: string;
  reason: string;
  timestamp: string;
}

export interface AllowedConnectionRecord {
  method: string;
  host: string;
  port: number;
  pinnedIp: string;
  family: 4 | 6;
  viaHarness: boolean;
}

export interface SsrfProxyOptions {
  dnsLookup?: DnsLookupFn;
  harnessToken?: string;
  harnessSecret?: string;
  connectTimeoutMs?: number;
  requestTimeoutMs?: number;
}

interface ValidationOutcome {
  allowed: boolean;
  pinnedIp?: string;
  family?: 4 | 6;
  viaHarness?: boolean;
  resolvedIp?: string;
  reason?: string;
}

async function defaultDnsLookup(hostname: string): Promise<DnsLookupResult[]> {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({
    address: r.address,
    family: r.family === 6 ? 6 : 4,
  }));
}

function parseConnectAuthority(authority: string): { host: string; port: number } | null {
  if (!authority) return null;
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx === -1) return null;
    const host = authority.slice(1, closeIdx);
    const rest = authority.slice(closeIdx + 1);
    if (!rest) return { host, port: 443 };
    if (!rest.startsWith(':')) return null;
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port };
  }
  const colonIdx = authority.lastIndexOf(':');
  if (colonIdx === -1) {
    return { host: authority, port: 443 };
  }
  const host = authority.slice(0, colonIdx);
  const port = Number(authority.slice(colonIdx + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

export class SsrfProxyServer {
  private readonly server: http.Server;
  private readonly dnsLookup: DnsLookupFn;
  private readonly harnessResult: HarnessVerificationResult;
  private readonly connectTimeoutMs: number;
  private readonly requestTimeoutMs: number;
  private readonly blockedRequests: BlockedRequestRecord[] = [];
  private readonly allowedConnections: AllowedConnectionRecord[] = [];
  private readonly activeSockets = new Set<net.Socket>();
  private boundPort = 0;

  constructor(options: SsrfProxyOptions = {}) {
    this.dnsLookup = options.dnsLookup ?? defaultDnsLookup;
    this.harnessResult = verifyHarnessAllowlistToken(options.harnessToken, options.harnessSecret);
    this.connectTimeoutMs = options.connectTimeoutMs ?? 10_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 15_000;

    this.server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    this.server.on('connect', (req, clientSocket, head) => {
      void this.handleConnectRequest(req, clientSocket as net.Socket, head);
    });

    this.server.on('connection', (socket) => {
      this.activeSockets.add(socket);
      socket.on('close', () => {
        this.activeSockets.delete(socket);
      });
    });
  }

  get port(): number {
    return this.boundPort;
  }

  get url(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  get harnessStatus(): HarnessVerificationResult {
    return this.harnessResult;
  }

  getBlockedRequests(): BlockedRequestRecord[] {
    return [...this.blockedRequests];
  }

  getAllowedConnections(): AllowedConnectionRecord[] {
    return [...this.allowedConnections];
  }

  clearLogs(): void {
    this.blockedRequests.length = 0;
    this.allowedConnections.length = 0;
  }

  async start(): Promise<{ host: string; port: number; url: string }> {
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', () => {
        this.server.removeListener('error', reject);
        const addr = this.server.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('Failed to bind SSRF proxy to ephemeral TCP port'));
          return;
        }
        this.boundPort = addr.port;
        resolve();
      });
    });

    return { host: '127.0.0.1', port: this.boundPort, url: this.url };
  }

  async stop(): Promise<void> {
    for (const socket of this.activeSockets) {
      socket.destroy();
    }
    this.activeSockets.clear();
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
    });
  }

  private recordBlock(
    method: string,
    url: string,
    host: string,
    port: number,
    reason: string,
    resolvedIp?: string,
  ): void {
    this.blockedRequests.push({
      method,
      url,
      host,
      port,
      ...(resolvedIp ? { resolvedIp } : {}),
      reason,
      timestamp: new Date().toISOString(),
    });
  }

  private findHarnessEntry(hostname: string, ip: string, port: number): HarnessAllowlistEntry | undefined {
    if (!this.harnessResult.valid) return undefined;
    const lowerHost = hostname.toLowerCase();
    const cleanIp = stripIpBracketsAndZone(ip);
    const now = Date.now();
    return this.harnessResult.entries.find(
      (entry) =>
        entry.host === lowerHost &&
        entry.ip === cleanIp &&
        entry.port === port &&
        (entry.expiresAt === undefined || entry.expiresAt >= now),
    );
  }

  private async resolveAndValidateTarget(rawHost: string, port: number): Promise<ValidationOutcome> {
    const hostname = stripIpBracketsAndZone(rawHost).toLowerCase();
    if (!hostname) {
      return { allowed: false, reason: 'empty_hostname' };
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { allowed: false, reason: 'invalid_port' };
    }

    const literalFamily = net.isIP(hostname);
    if (literalFamily !== 0) {
      const check = isPublicIp(hostname);
      if (!check.allowed) {
        return {
          allowed: false,
          resolvedIp: check.normalizedIp,
          reason: check.reason ?? 'non_public_ip',
        };
      }
      return {
        allowed: true,
        pinnedIp: check.normalizedIp,
        family: check.family === 6 ? 6 : 4,
        viaHarness: false,
      };
    }

    // Resolve DNS ONCE per connection
    let records: DnsLookupResult[];
    try {
      records = await this.dnsLookup(hostname);
    } catch {
      return { allowed: false, reason: 'dns_resolution_failed' };
    }

    if (!records || records.length === 0) {
      return { allowed: false, reason: 'dns_no_records' };
    }

    // Validate ALL returned records; fail closed if any record is non-public and not HMAC-allowlisted
    let selectedIp: string | undefined;
    let selectedFamily: 4 | 6 | undefined;
    let selectedViaHarness = false;

    for (const record of records) {
      const check = isPublicIp(record.address);
      if (check.allowed) {
        if (!selectedIp) {
          selectedIp = check.normalizedIp;
          selectedFamily = check.family === 6 ? 6 : 4;
          selectedViaHarness = false;
        }
        continue;
      }

      const harnessEntry = this.findHarnessEntry(hostname, check.normalizedIp, port);
      if (harnessEntry) {
        if (!selectedIp) {
          selectedIp = harnessEntry.ip;
          selectedFamily = net.isIP(harnessEntry.ip) === 6 ? 6 : 4;
          selectedViaHarness = true;
        }
        continue;
      }

      return {
        allowed: false,
        resolvedIp: check.normalizedIp,
        reason: check.reason ?? 'non_public_ip',
      };
    }

    if (!selectedIp || !selectedFamily) {
      return { allowed: false, reason: 'no_valid_ip' };
    }

    return {
      allowed: true,
      pinnedIp: selectedIp,
      family: selectedFamily,
      viaHarness: selectedViaHarness,
    };
  }

  private async handleHttpRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '';

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      this.recordBlock(method, rawUrl, '', 0, 'invalid_proxy_url');
      res.writeHead(400, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ error: 'ssrf_blocked', reason: 'invalid_proxy_url' }));
      return;
    }

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      const reason = `disallowed_scheme:${parsedUrl.protocol}`;
      this.recordBlock(method, rawUrl, parsedUrl.hostname, 0, reason);
      res.writeHead(403, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ error: 'ssrf_blocked', reason }));
      return;
    }

    const hostname = stripIpBracketsAndZone(parsedUrl.hostname).toLowerCase();
    const port = parsedUrl.port
      ? Number(parsedUrl.port)
      : parsedUrl.protocol === 'https:'
        ? 443
        : 80;

    const validation = await this.resolveAndValidateTarget(hostname, port);
    if (!validation.allowed || !validation.pinnedIp || !validation.family) {
      const reason = validation.reason ?? 'ssrf_blocked';
      this.recordBlock(method, rawUrl, hostname, port, reason, validation.resolvedIp);
      res.writeHead(403, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ error: 'ssrf_blocked', reason }));
      return;
    }

    const pinnedIp = validation.pinnedIp;
    const pinnedFamily = validation.family;

    this.allowedConnections.push({
      method,
      host: hostname,
      port,
      pinnedIp,
      family: pinnedFamily,
      viaHarness: Boolean(validation.viaHarness),
    });

    const forwardHeaders: http.OutgoingHttpHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (
        lower === 'proxy-connection' ||
        lower === 'proxy-authorization' ||
        lower === 'proxy-authenticate' ||
        lower === 'keep-alive'
      ) {
        continue;
      }
      forwardHeaders[k] = v;
    }
    forwardHeaders.connection = 'close';

    const pinnedLookup: http.RequestOptions['lookup'] = (_host, opts, cb) => {
      if (opts && opts.all) {
        cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
        return;
      }
      cb(null, pinnedIp, pinnedFamily);
    };

    const requestOptions: http.RequestOptions = {
      host: hostname,
      port,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      method,
      headers: forwardHeaders,
      lookup: pinnedLookup,
      timeout: this.requestTimeoutMs,
      createConnection: () => {
        const tcpSocket = net.connect({
          host: pinnedIp,
          port,
          family: pinnedFamily,
        });
        tcpSocket.setTimeout(this.connectTimeoutMs);
        if (parsedUrl.protocol === 'https:') {
          return tls.connect({
            socket: tcpSocket,
            servername: hostname,
          });
        }
        return tcpSocket;
      },
    };

    const transport = parsedUrl.protocol === 'https:' ? https : http;
    const upstreamReq = transport.request(requestOptions, (upstreamRes) => {
      res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
      upstreamRes.pipe(res);
    });

    upstreamReq.on('timeout', () => {
      upstreamReq.destroy(new Error('Upstream request timeout'));
    });

    upstreamReq.on('error', (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify({ error: 'upstream_error', message: err.message }));
      } else {
        res.destroy();
      }
    });

    req.on('aborted', () => {
      upstreamReq.destroy();
    });

    req.pipe(upstreamReq);
  }

  private async handleConnectRequest(
    req: http.IncomingMessage,
    clientSocket: net.Socket,
    head: Buffer,
  ): Promise<void> {
    const rawTarget = req.url ?? '';
    const parsed = parseConnectAuthority(rawTarget);
    if (!parsed) {
      this.recordBlock('CONNECT', rawTarget, '', 0, 'invalid_connect_target');
      clientSocket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      return;
    }

    const validation = await this.resolveAndValidateTarget(parsed.host, parsed.port);
    if (!validation.allowed || !validation.pinnedIp || !validation.family) {
      const reason = validation.reason ?? 'ssrf_blocked';
      this.recordBlock('CONNECT', rawTarget, parsed.host, parsed.port, reason, validation.resolvedIp);
      clientSocket.end(
        `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSSRF Blocked: ${reason}\r\n`,
      );
      return;
    }

    const pinnedIp = validation.pinnedIp;
    const pinnedFamily = validation.family;

    this.allowedConnections.push({
      method: 'CONNECT',
      host: parsed.host.toLowerCase(),
      port: parsed.port,
      pinnedIp,
      family: pinnedFamily,
      viaHarness: Boolean(validation.viaHarness),
    });

    const upstreamSocket = net.connect({
      host: pinnedIp,
      port: parsed.port,
      family: pinnedFamily,
    });
    this.activeSockets.add(upstreamSocket);

    upstreamSocket.setTimeout(this.connectTimeoutMs);
    upstreamSocket.on('timeout', () => {
      upstreamSocket.destroy();
      clientSocket.destroy();
    });

    upstreamSocket.on('connect', () => {
      upstreamSocket.setTimeout(0);
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });

    const cleanup = (): void => {
      this.activeSockets.delete(upstreamSocket);
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!upstreamSocket.destroyed) upstreamSocket.destroy();
    };

    upstreamSocket.on('error', () => {
      if (clientSocket.writable && !clientSocket.destroyed) {
        clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      }
      cleanup();
    });
    clientSocket.on('error', cleanup);
    upstreamSocket.on('close', cleanup);
    clientSocket.on('close', cleanup);
  }
}
