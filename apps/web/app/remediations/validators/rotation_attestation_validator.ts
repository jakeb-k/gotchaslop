import vine from '@vinejs/vine'
import {
  MAX_PROVIDER_NOTE_LENGTH,
  SECRET_FINGERPRINT_HEX_RE,
} from '../repositories/rotation_attestation_repository.js'

const hexFingerprintRule = vine.createRule((value, _options, field) => {
  if (typeof value !== 'string') return
  if (!SECRET_FINGERPRINT_HEX_RE.test(value.trim())) {
    field.report(
      'The {{ field }} field must be a valid hex HMAC secret fingerprint',
      'hexFingerprint',
      field
    )
  }
})

export const createRotationAttestationValidator = vine.compile(
  vine.object({
    secretFingerprintHmac: vine
      .string()
      .trim()
      .minLength(16)
      .maxLength(128)
      .use(hexFingerprintRule()),
    providerNote: vine.string().trim().minLength(1).maxLength(MAX_PROVIDER_NOTE_LENGTH),
  })
)
