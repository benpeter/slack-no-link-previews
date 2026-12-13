const fromBase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
const toBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
const importKey = (keyBase64) => crypto.subtle.importKey('raw', fromBase64(keyBase64), 'AES-GCM', false, ['encrypt', 'decrypt']);

export async function seal(keyBase64, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await importKey(keyBase64), new TextEncoder().encode(plaintext));
  return `${toBase64(iv)}.${toBase64(new Uint8Array(ciphertext))}`;
}

export async function open(keyBase64, sealed) {
  const [iv, ciphertext] = sealed.split('.').map(fromBase64);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, await importKey(keyBase64), ciphertext);
  return new TextDecoder().decode(plaintext);
}
