// AES-GCM (WebCrypto) for the session tokens kept in D1, with a key from the
// SESSION_KEY secret. Someone who can read the database but not the Worker's
// secrets then cannot act as the bot.

const PREFIX = 'v1.'
const enc = new TextEncoder()
const dec = new TextDecoder()
const b64 = (bytes) => btoa(String.fromCharCode(...bytes))
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))

// `secret`: 32 random bytes in base64 (`openssl rand -base64 32`).
export async function sealer(secret) {
  let raw = null
  try {
    raw = unb64(String(secret ?? '').trim())
  } catch {
    // not base64
  }
  if (raw?.length !== 32) throw new Error('SESSION_KEY must be 32 random bytes in base64 (openssl rand -base64 32)')
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt'])
  return {
    isSealed: (value) => typeof value === 'string' && value.startsWith(PREFIX),

    // `label` names what the value is (bound in as additional data), so a
    // sealed value cannot be moved to another column or account.
    async seal(text, label) {
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(label) }, key, enc.encode(text))
      return `${PREFIX}${b64(iv)}.${b64(new Uint8Array(ct))}`
    },

    // The text, or null when `value` was not sealed with this key and label.
    async open(value, label) {
      if (typeof value !== 'string' || !value.startsWith(PREFIX)) return null
      try {
        const [iv, ct] = value.slice(PREFIX.length).split('.')
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv), additionalData: enc.encode(label) }, key, unb64(ct))
        return dec.decode(pt)
      } catch {
        return null
      }
    },
  }
}
