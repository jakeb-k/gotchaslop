import type { AdaptiveTestRunner } from './types.js'

export function resolveTestExtension(runner: AdaptiveTestRunner): string {
  if (runner === 'playwright') return '.spec.ts'
  if (runner === 'node_test') return '.test.mjs'
  return '.test.ts'
}

export function renderRunnerSuite(params: {
  runner: AdaptiveTestRunner
  imports: readonly string[]
  suiteName: string
  testName: string
  bodyLines: readonly string[]
}): string {
  const indentedBody = params.bodyLines.map((line) => (line ? `    ${line}` : '')).join('\n')

  if (params.runner === 'vitest') {
    return [
      `import { describe, expect, it } from 'vitest'`,
      ...params.imports,
      '',
      `describe(${JSON.stringify(params.suiteName)}, () => {`,
      `  it(${JSON.stringify(params.testName)}, () => {`,
      indentedBody,
      `  })`,
      `})`,
      '',
    ].join('\n')
  }

  if (params.runner === 'jest') {
    return [
      `import { describe, expect, test } from '@jest/globals'`,
      ...params.imports,
      '',
      `describe(${JSON.stringify(params.suiteName)}, () => {`,
      `  test(${JSON.stringify(params.testName)}, () => {`,
      indentedBody,
      `  })`,
      `})`,
      '',
    ].join('\n')
  }

  if (params.runner === 'playwright') {
    return [
      `import { expect, test } from '@playwright/test'`,
      ...params.imports,
      '',
      `test(${JSON.stringify(`${params.suiteName}: ${params.testName}`)}, async ({ page }) => {`,
      indentedBody,
      `})`,
      '',
    ].join('\n')
  }

  return [
    `import assert from 'node:assert/strict'`,
    `import { describe, it } from 'node:test'`,
    ...params.imports,
    '',
    `describe(${JSON.stringify(params.suiteName)}, () => {`,
    `  it(${JSON.stringify(params.testName)}, () => {`,
    indentedBody,
    `  })`,
    `})`,
    '',
  ].join('\n')
}

export function renderAssertTruthy(runner: AdaptiveTestRunner, expr: string, message: string): string {
  if (runner === 'node_test') {
    return `assert.ok(${expr}, ${JSON.stringify(message)})`
  }
  return `expect(${expr}).toBeTruthy()`
}

export function renderAssertFalsy(runner: AdaptiveTestRunner, expr: string, message: string): string {
  if (runner === 'node_test') {
    return `assert.equal(Boolean(${expr}), false, ${JSON.stringify(message)})`
  }
  return `expect(Boolean(${expr})).toBe(false)`
}
