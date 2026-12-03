import vine from '@vinejs/vine'

export const dispatchScanValidator = vine.compile(
  vine.object({
    jurisdiction: vine.enum(['AU', 'US-Federal', 'US-CA'] as const).optional(),
  })
)
