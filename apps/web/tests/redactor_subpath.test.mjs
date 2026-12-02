import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Redactor } from '@gotchaslop/audit-engine/redactor'

describe('@gotchaslop/web -> @gotchaslop/audit-engine/redactor subpath', () => {
  it('resolves the zero-playwright redactor subpath from apps/web', () => {
    const redactor = new Redactor()
    const result = redactor.redactString('token=sk_test_gotchaslop_abcdef123456', {
      targetId: 'web-smoke-target',
      serverKey: 'smoke-test-hmac-key',
    })

    assert.equal(result.matches.length, 1)
    assert.ok(!result.text.includes('sk_test_gotchaslop_abcdef123456'))
  })
})
