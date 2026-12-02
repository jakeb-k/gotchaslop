import vine from '@vinejs/vine'

export const registerValidator = vine.compile(
  vine.object({
    fullName: vine.string().trim().minLength(1).maxLength(120).optional(),
    email: vine.string().trim().email().normalizeEmail().maxLength(254),
    password: vine.string().minLength(8).maxLength(128),
    workspaceName: vine.string().trim().minLength(2).maxLength(120).optional(),
  })
)

export const loginValidator = vine.compile(
  vine.object({
    email: vine.string().trim().email().normalizeEmail().maxLength(254),
    password: vine.string().minLength(1).maxLength(128),
  })
)
