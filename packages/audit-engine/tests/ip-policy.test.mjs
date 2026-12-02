import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import crypto from 'node:crypto'
import { describe, it } from 'node:test'
import {
  MIN_HARNESS_SECRET_LENGTH,
  ipv4ToUint32,
  ipv6ToBigInt,
  isPublicIp,
  signHarnessAllowlistToken,
  stripIpBracketsAndZone,
  verifyHarnessAllowlistToken,
} from '../dist/network-guard/index.js'

const VALID_SECRET = 'gotchaslop-hmac-secret-at-least-32-chars!'

describe('ip-policy and HMAC harness allowlist', () => {
  it('blocks non-public IPv4, IPv6, IPv4-mapped, 6to4, Teredo, and NAT64 ranges', () => {
    const blockedCases = [
      ['0.0.0.0', 'ipv4_unspecified'],
      ['10.0.0.1', 'ipv4_rfc1918'],
      ['100.64.0.1', 'ipv4_cgnat'],
      ['127.0.0.1', 'ipv4_loopback'],
      ['127.255.255.254', 'ipv4_loopback'],
      ['169.254.169.254', 'ipv4_link_local_metadata'],
      ['172.16.0.1', 'ipv4_rfc1918'],
      ['192.0.0.1', 'ipv4_ietf_protocol'],
      ['192.0.2.1', 'ipv4_test_net'],
      ['192.168.1.1', 'ipv4_rfc1918'],
      ['198.18.0.1', 'ipv4_benchmark'],
      ['198.51.100.1', 'ipv4_test_net'],
      ['203.0.113.1', 'ipv4_test_net'],
      ['224.0.0.1', 'ipv4_multicast'],
      ['240.0.0.1', 'ipv4_reserved_broadcast'],
      ['255.255.255.255', 'ipv4_reserved_broadcast'],
      ['::', 'ipv6_unspecified'],
      ['::1', 'ipv6_loopback'],
      ['[::1]', 'ipv6_loopback'],
      ['::127.0.0.1', 'ipv6_ipv4_compatible'],
      ['fe80::1%eth0', 'ipv6_link_local'],
      ['fc00::1', 'ipv6_unique_local'],
      ['fd12:3456:789a::1', 'ipv6_unique_local'],
      ['fec0::1', 'ipv6_site_local'],
      ['ff02::1', 'ipv6_multicast'],
      ['100::1', 'ipv6_discard'],
      ['2001:db8::1', 'ipv6_documentation'],
      ['::ffff:127.0.0.1', 'ipv4_mapped_ipv4_loopback'],
      ['::ffff:169.254.169.254', 'ipv4_mapped_ipv4_link_local_metadata'],
      ['::ffff:10.0.0.1', 'ipv4_mapped_ipv4_rfc1918'],
      ['::ffff:7f00:1', 'ipv4_mapped_ipv4_loopback'],
      ['2002:7f00:0001::1', 'ipv6_6to4'],
      ['2002:a9fe:a9fe::1', 'ipv6_6to4'],
      ['2001:0000:4136:e378:8000:63bf:3fff:fdd2', 'ipv6_teredo'],
      ['64:ff9b::127.0.0.1', 'ipv6_nat64'],
      ['64:ff9b::93.184.216.34', 'ipv6_nat64'],
      ['64:ff9b:1::1', 'ipv6_nat64_local'],
    ]

    for (const [ip, expectedReason] of blockedCases) {
      const result = isPublicIp(ip)
      assert.equal(result.allowed, false, `Expected ${ip} to be blocked`)
      assert.equal(result.reason, expectedReason, `Expected ${ip} reason ${expectedReason}`)
    }
  })

  it('allows valid public IPv4, IPv6, and public IPv4-mapped IPv6 addresses', () => {
    const publicIps = [
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '2606:2800:220:1:248:1893:25c8:1946',
      '::ffff:93.184.216.34',
    ]
    for (const ip of publicIps) {
      const result = isPublicIp(ip)
      assert.equal(result.allowed, true, `Expected ${ip} to be allowed`)
    }
  })

  it('rejects invalid IP strings and malformed IPv4/IPv6 inputs', () => {
    assert.equal(isPublicIp('not-an-ip').allowed, false)
    assert.equal(isPublicIp('not-an-ip').reason, 'invalid_ip')
    assert.equal(stripIpBracketsAndZone(' [fe80::1%eth0] '), 'fe80::1')
    assert.throws(() => ipv4ToUint32('1.2.3'))
    assert.throws(() => ipv4ToUint32('1.2.3.abc'))
    assert.throws(() => ipv4ToUint32('1.2.3.256'))
    assert.throws(() => ipv6ToBigInt('2001::1::2'))
    assert.throws(() => ipv6ToBigInt('1.2.3.4:1::1'))
    assert.throws(() => ipv6ToBigInt('1:2:3:4:5:6:7:8:9'))
    assert.throws(() => ipv6ToBigInt('1:2::3:4:5:6:7:8:9'))
    assert.throws(() => ipv6ToBigInt('zzzz::1'))
  })

  it('enforces >= 32-char HMAC secret and mandatory expiresAt on signing and verification', () => {
    assert.equal(MIN_HARNESS_SECRET_LENGTH, 32)
    const futureExpiry = Date.now() + 60_000

    assert.throws(
      () =>
        signHarnessAllowlistToken(
          [{ host: 'demo.test', ip: '127.0.0.1', port: 4173, expiresAt: futureExpiry }],
          'short-secret-under-32-chars'
        ),
      /at least 32 characters/
    )

    assert.throws(
      () =>
        signHarnessAllowlistToken(
          [{ host: 'demo.test', ip: '127.0.0.1', port: 4173 }],
          VALID_SECRET
        ),
      /missing_expires_at/
    )

    assert.throws(
      () =>
        signHarnessAllowlistToken(
          [{ host: 'demo.test', ip: 'not-an-ip', port: 4173, expiresAt: futureExpiry }],
          VALID_SECRET
        ),
      /invalid_entry_ip/
    )

    assert.throws(
      () =>
        signHarnessAllowlistToken(
          [{ host: 'demo.test', ip: '127.0.0.1', port: 70000, expiresAt: futureExpiry }],
          VALID_SECRET
        ),
      /invalid_entry_port/
    )

    const token = signHarnessAllowlistToken(
      [{ host: ' DEMO.TEST ', ip: '[127.0.0.1]', port: 4173, expiresAt: futureExpiry }],
      VALID_SECRET
    )

    const verified = verifyHarnessAllowlistToken(token, VALID_SECRET, futureExpiry - 1000)
    assert.equal(verified.valid, true)
    assert.deepEqual(verified.entries, [
      { host: 'demo.test', ip: '127.0.0.1', port: 4173, expiresAt: futureExpiry },
    ])

    const expired = verifyHarnessAllowlistToken(token, VALID_SECRET, futureExpiry)
    assert.equal(expired.valid, false)
    assert.equal(expired.reason, 'token_expired')

    const weakVerify = verifyHarnessAllowlistToken(token, 'too-short')
    assert.equal(weakVerify.valid, false)
    assert.equal(weakVerify.reason, 'missing_or_weak_secret')
  })

  it('rejects malformed, tampered, or missing-expiresAt harness tokens', () => {
    const validToken = signHarnessAllowlistToken(
      [{ host: 'demo.test', ip: '127.0.0.1', port: 4173, expiresAt: Date.now() + 60_000 }],
      VALID_SECRET
    )
    const [payloadB64, sigB64] = validToken.split('.')

    assert.equal(verifyHarnessAllowlistToken(undefined, VALID_SECRET).reason, 'missing_token')
    assert.equal(verifyHarnessAllowlistToken('bad-token', VALID_SECRET).reason, 'malformed_token')
    assert.equal(
      verifyHarnessAllowlistToken(`${payloadB64}.${sigB64.slice(0, -2)}AA`, VALID_SECRET).reason,
      'invalid_signature'
    )

    const legacyWithoutExpiry = signHarnessTokenWithoutValidation(
      [{ host: 'demo.test', ip: '127.0.0.1', port: 4173 }],
      VALID_SECRET
    )
    assert.equal(
      verifyHarnessAllowlistToken(legacyWithoutExpiry, VALID_SECRET).reason,
      'missing_expires_at'
    )
  })

  it('disables HMAC harness allowlist completely when NODE_ENV === production', () => {
    const prevNodeEnv = process.env.NODE_ENV
    const token = signHarnessAllowlistToken(
      [{ host: 'demo.test', ip: '127.0.0.1', port: 4173, expiresAt: Date.now() + 60_000 }],
      VALID_SECRET
    )
    try {
      process.env.NODE_ENV = 'production'
      const result = verifyHarnessAllowlistToken(token, VALID_SECRET)
      assert.equal(result.valid, false)
      assert.equal(result.reason, 'harness_disabled_in_production')
      assert.deepEqual(result.entries, [])
    } finally {
      if (prevNodeEnv === undefined) {
        delete process.env.NODE_ENV
      } else {
        process.env.NODE_ENV = prevNodeEnv
      }
    }
  })
})

function signHarnessTokenWithoutValidation(payload, secret) {
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')
  const sigB64 = crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url')
  return `${payloadB64}.${sigB64}`
}
