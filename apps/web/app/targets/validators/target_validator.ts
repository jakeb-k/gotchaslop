import vine from '@vinejs/vine'

export const createTargetValidator = vine.compile(
  vine.object({
    url: vine
      .string()
      .trim()
      .url({ require_protocol: true, require_tld: false, protocols: ['http', 'https'] })
      .maxLength(2048),
    kind: vine.enum(['synthetic_showcase', 'external_url'] as const),
    demoSlug: vine.string().trim().minLength(1).maxLength(120).optional(),
  })
)

export const requestVerificationValidator = vine.compile(
  vine.object({
    method: vine.enum(['well_known_file', 'html_meta_tag', 'github_repo_binding'] as const),
  })
)
