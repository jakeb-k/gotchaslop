import vine from '@vinejs/vine'
import { DISPOSITION_STATUSES, MAX_DISPOSITION_RATIONALE_LENGTH } from '../types.js'

export const createDispositionValidator = vine.compile(
  vine.object({
    disposition: vine.enum(DISPOSITION_STATUSES),
    rationale: vine.string().trim().minLength(1).maxLength(MAX_DISPOSITION_RATIONALE_LENGTH),
  })
)
