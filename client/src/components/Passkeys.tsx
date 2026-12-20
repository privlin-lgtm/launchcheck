// Passkey management in the account card. Logging in with a passkey is in store/authSlice.ts.
import { useEffect, useState } from 'react'
import {
  browserSupportsWebAuthn,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
} from '@simplewebauthn/browser'
import { api } from '../store/api'
import { isPasskeyHere, notePasskeyHere } from '../store/authSlice'

// One passkey as GET /api/auth/passkey returns it (dates are ISO strings).
type Passkey = { id: string; created_at: string; last_used_at: string | null }

// Checked once: whether the browser can use passkeys does not change while the page is open.
const passkeysSupported = browserSupportsWebAuthn()

// "4 Dec 2026" and "4 Dec 2026, 14:02", in the visitor's own locale order.
const date = (iso: string) =>
  new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
const dateTime = (iso: string) =>
  new Date(iso).toLocaleString(undefined, {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })

// The logged-in user's passkeys: list, add and remove. Shown inside the "Your account" card.
// Without WebAuthn support only the Add button hides; the list and Remove stay, so a lost
// passkey can still be removed from an old browser.
export function Passkeys() {
  // null until the first answer, so "No passkeys yet" never flashes before the list.
  const [passkeys, setPasskeys] = useState<Passkey[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  // Load the list when the account view appears.
  useEffect(() => {
    api<{ passkeys: Passkey[] }>('/api/auth/passkey')
      .then(({ passkeys }) => setPasskeys(passkeys))
      .catch((err: Error) => setError(`Could not load your passkeys: ${err.message}`))
  }, [])

  // Run one add or remove and show its error, if any. Same pattern as AuthForm:
  // aria-disabled keeps keyboard focus on the button, and this ignores repeat clicks.
  async function attempt(request: () => Promise<void>) {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      await request()
    } catch (err) {
      setError((err as { message?: string }).message ?? 'Something went wrong. Try again.')
    } finally {
      setBusy(false)
    }
  }

  // The server makes a challenge, the browser creates the passkey (fingerprint, face or PIN),
  // and the server checks and stores it. A cancelled browser prompt shows its reason.
  const onAdd = () =>
    attempt(async () => {
      const optionsJSON = await api<PublicKeyCredentialCreationOptionsJSON>(
        '/api/auth/passkey/register/options',
        { method: 'POST' },
      )
      const response = await startRegistration({ optionsJSON })
      const { passkey } = await api<{ passkey: Passkey }>('/api/auth/passkey/register/verify', {
        body: response,
      })
      notePasskeyHere(response)
      setPasskeys((list) => [...(list ?? []), passkey])
    })

  const onRemove = (id: string) =>
    attempt(async () => {
      // The passkey also stays on the device until the user deletes it there, so say so.
      if (
        !window.confirm(
          'Remove this passkey? It will stop working on LaunchCheck, but stays on your device until you delete it there. ' +
            'You can still log in with your email and password.',
        )
      )
        return
      await api<void>(`/api/auth/passkey/${encodeURIComponent(id)}`, { method: 'DELETE' })
      setPasskeys((list) => (list ?? []).filter((p) => p.id !== id))
    })

  return (
    <div className="stack">
      <h3>Passkeys</h3>
      {passkeys?.length === 0 && (
        <p className="hint">
          No passkeys yet. A passkey logs you in with your fingerprint, face or device PIN, without a password.
        </p>
      )}
      {passkeys && passkeys.length > 0 && (
        <ul className="apps">
          {passkeys.map((p) => (
            <li key={p.id}>
              <span>
                Added {date(p.created_at)}
                {isPasskeyHere(p.id) && ' (this device)'}
              </span>
              <span className="hint">
                {p.last_used_at ? `Last used ${dateTime(p.last_used_at)}` : 'Not used yet'}
              </span>
              <button type="button" className="secondary" aria-disabled={busy} onClick={() => onRemove(p.id)}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {error && (
        <p className="bad" role="alert">
          {error}
        </p>
      )}
      {/* One passkey per device is enough, so Add hides where there is one. It waits for the
          list, or it would flash first. Removing that passkey brings it back. */}
      {passkeysSupported &&
        passkeys &&
        (passkeys.some((p) => isPasskeyHere(p.id)) ? (
          <p className="hint">This device has a passkey.</p>
        ) : (
          <button type="button" aria-disabled={busy} onClick={onAdd}>
            Add a passkey
          </button>
        ))}
    </div>
  )
}
