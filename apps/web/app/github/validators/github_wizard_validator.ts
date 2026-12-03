import vine from '@vinejs/vine'

export const verifyOAuthValidator = vine.compile(
  vine.object({
    accessToken: vine.string().trim().minLength(4).maxLength(512),
  })
)

const SAFE_INSTALLATION_ID_PATTERN = /^[a-zA-Z0-9_-]{1,64}$/

export const installAppValidator = vine.compile(
  vine.object({
    installationId: vine.string().trim().regex(SAFE_INSTALLATION_ID_PATTERN),
    repositorySelection: vine.enum(['selected', 'only_selected', 'all'] as const),
  })
)

export const linkRepoValidator = vine.compile(
  vine.object({
    targetId: vine.string().trim().uuid(),
    owner: vine.string().trim().minLength(1).maxLength(120),
    repo: vine.string().trim().minLength(1).maxLength(120),
    permissions: vine.record(vine.enum(['read', 'write', 'admin'] as const)).optional(),
  })
)
