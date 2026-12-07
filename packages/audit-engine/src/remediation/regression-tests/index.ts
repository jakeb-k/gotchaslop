import { Redactor } from '../../redactor/index.js'
import { assertValidRedactionContext, redactAndVerifyText } from '../redaction-helper.js'
import { assertNoBannedWordingText } from '../wording.js'
import { detectRegressionTestEnvironment } from './runner-detector.js'
import { buildProposedTestsForRule } from './templates.js'
import type { GenerateRegressionTestsInput, GenerateRegressionTestsResult } from './types.js'

export * from './types.js'
export { detectRegressionTestEnvironment } from './runner-detector.js'

function scrubLocation(input: GenerateRegressionTestsInput): string {
  const rawLocation = input.finding.location?.split('#')[0]?.trim() ?? ''
  if (!rawLocation) return ''
  if (!input.redactionContext) {
    return rawLocation
  }
  assertValidRedactionContext(input.redactionContext, 'Regression test generator')
  return redactAndVerifyText({
    input: rawLocation,
    redactor: input.redactor ?? new Redactor(),
    context: input.redactionContext,
    extraLiterals: input.extraSecretLiterals ?? [],
    callerLabel: 'Regression test location redaction',
  }).text
}

/**
 * Generates adaptive `proposedRegressionTests` matching the target repository's
 * installed runner (`vitest`, `jest`, `playwright`, or zero-dependency `node:test` `.mjs`).
 * Never invokes `npm install` or executes customer code.
 */
export function generateProposedRegressionTests(
  input: GenerateRegressionTestsInput
): GenerateRegressionTestsResult {
  const environment = detectRegressionTestEnvironment(input)
  const location = scrubLocation(input)
  const proposedRegressionTests = buildProposedTestsForRule({
    ruleId: input.finding.rule.id,
    location,
    env: environment,
    files: input.files,
  })

  for (const testSpec of proposedRegressionTests) {
    const rawProse = `${testSpec.description}\n${testSpec.content}`
    const authoredOnly = location
      ? rawProse.split(JSON.stringify(location)).join('').split(location).join('')
      : rawProse
    assertNoBannedWordingText(authoredOnly, `regression_test:${input.finding.rule.id}`)
  }

  return {
    environment,
    proposedRegressionTests,
  }
}
