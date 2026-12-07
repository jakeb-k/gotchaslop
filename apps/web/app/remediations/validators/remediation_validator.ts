import vine from '@vinejs/vine'
import { isSafeGitRef, isSafeRepoRelativePath } from '@gotchaslop/audit-engine/remediation'

const safeGitRefRule = vine.createRule((value, _options, field) => {
  if (typeof value !== 'string') return
  if (!isSafeGitRef(value)) {
    field.report('The {{ field }} field must be a valid git ref', 'safeGitRef', field)
  }
})

const safeRepoRelativePathRule = vine.createRule((value, _options, field) => {
  if (typeof value !== 'string') return
  if (!isSafeRepoRelativePath(value)) {
    field.report(
      'The {{ field }} field must be a safe repository-relative file path',
      'safeRepoRelativePath',
      field
    )
  }
})

export const remediationPlanValidator = vine.compile(
  vine.object({
    platform: vine
      .enum(['lovable', 'bolt', 'v0', 'replit', 'cursor', 'generic'] as const)
      .optional(),
    framework: vine
      .enum(['nextjs', 'vite_react', 'express', 'node', 'unknown'] as const)
      .optional(),
    hasCiWorkflows: vine.boolean().optional(),
    baseBranch: vine.string().trim().minLength(1).maxLength(120).use(safeGitRefRule()).optional(),
    files: vine
      .array(
        vine.object({
          path: vine.string().trim().minLength(1).maxLength(260).use(safeRepoRelativePathRule()),
          content: vine.string().maxLength(100_000),
        })
      )
      .maxLength(50)
      .optional(),
  })
)
