import type http from 'node:http'
import net from 'node:net'

const HOP_BY_HOP_HEADERS = new Set([
  'proxy-connection',
  'proxy-authorization',
  'proxy-authenticate',
  'keep-alive',
])

export function buildForwardHeaders(
  rawHeaders: http.IncomingHttpHeaders
): http.OutgoingHttpHeaders {
  const headers: http.OutgoingHttpHeaders = {}
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
      headers[key] = value
    }
  }
  headers.connection = 'close'
  return headers
}

function parseValidPort(rawPort: string): number | null {
  const port = Number(rawPort)
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null
}

function parseBracketedAuthority(authority: string): { host: string; port: number } | null {
  const closeIdx = authority.indexOf(']')
  if (closeIdx === -1) return null
  const host = authority.slice(1, closeIdx)
  const rest = authority.slice(closeIdx + 1)
  if (!rest) return { host, port: 443 }
  if (!rest.startsWith(':')) return null
  const port = parseValidPort(rest.slice(1))
  return port !== null ? { host, port } : null
}

export function parseConnectAuthority(authority: string): { host: string; port: number } | null {
  if (!authority) return null
  if (authority.startsWith('[')) {
    return parseBracketedAuthority(authority)
  }
  const colonIdx = authority.lastIndexOf(':')
  if (colonIdx === -1) return { host: authority, port: 443 }
  const host = authority.slice(0, colonIdx)
  const port = parseValidPort(authority.slice(colonIdx + 1))
  return host && port !== null ? { host, port } : null
}

export function writeJsonBlock(
  res: http.ServerResponse,
  statusCode: number,
  error: string,
  reason: string
): void {
  res.writeHead(statusCode, { 'content-type': 'application/json', connection: 'close' })
  res.end(JSON.stringify({ error, reason }))
}

export function bridgeConnectTunnel(params: {
  clientSocket: net.Socket
  head: Buffer
  pinnedIp: string
  port: number
  pinnedFamily: 4 | 6
  connectTimeoutMs: number
  activeSockets: Set<net.Socket>
}): void {
  const { clientSocket, head, pinnedIp, port, pinnedFamily, connectTimeoutMs, activeSockets } = params
  const upstreamSocket = net.connect({ host: pinnedIp, port, family: pinnedFamily })
  activeSockets.add(upstreamSocket)
  upstreamSocket.setTimeout(connectTimeoutMs)

  const cleanup = (): void => {
    activeSockets.delete(upstreamSocket)
    if (!clientSocket.destroyed) clientSocket.destroy()
    if (!upstreamSocket.destroyed) upstreamSocket.destroy()
  }

  upstreamSocket.on('timeout', cleanup)
  upstreamSocket.on('connect', () => {
    upstreamSocket.setTimeout(0)
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    if (head.length > 0) upstreamSocket.write(head)
    upstreamSocket.pipe(clientSocket)
    clientSocket.pipe(upstreamSocket)
  })
  upstreamSocket.on('error', () => {
    if (clientSocket.writable && !clientSocket.destroyed) {
      clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n', cleanup)
    } else {
      cleanup()
    }
  })
  clientSocket.on('error', cleanup)
  upstreamSocket.on('close', cleanup)
  clientSocket.on('close', cleanup)
}
