// The log-in and sign-up form. The passkey log-in steps are in store/authSlice.ts (passkeyLogin).
import { useState, type FormEvent } from 'react'
import { browserSupportsWebAuthn } from '@simplewebauthn/browser'
import { useAppDispatch } from '../store'
import { login, passkeyLogin, signup } from '../store/authSlice'

// Checked once: whether the browser can use passkeys does not change while the page is open.
const passkeysSupported = browserSupportsWebAuthn()

// One form for both log-in and sign-up; a button switches between them.
// In log-in mode a second button logs in with a passkey instead (no email or password).
// On success the Redux user is set and App swaps this form for the logged-in view.
export function AuthForm() {
  const dispatch = useAppDispatch()
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const isSignup = mode === 'signup'

  // Run one log-in or sign-up request and show its error, if any.
  async function attempt(request: () => Promise<unknown>) {
    // Ignore repeat clicks while one is running. The buttons use aria-disabled rather
    // than disabled, so keyboard focus stays on them.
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

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const creds = { email: String(form.get('email')), password: String(form.get('password')) }
    // unwrap() turns a rejected thunk into a thrown error carrying the server's message.
    attempt(() => dispatch(isSignup ? signup(creds) : login(creds)).unwrap())
  }

  return (
    <section className="card">
      <h2>{isSignup ? 'Create an account' : 'Log in'}</h2>
      <form className="stack" onSubmit={onSubmit}>
        <label>
          Email
          <input
            name="email"
            type="email"
            autoComplete="email"
            maxLength={254}
            required
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? 'auth-error' : undefined}
          />
        </label>
        <label>
          Password
          {/* No maxLength: the browser counts characters, the server counts bytes,
              so the server's message is the one source of truth for the upper limit. */}
          <input
            name="password"
            type="password"
            autoComplete={isSignup ? 'new-password' : 'current-password'}
            minLength={isSignup ? 8 : undefined}
            required
            aria-invalid={error ? true : undefined}
            aria-describedby={
              [isSignup && 'password-hint', error && 'auth-error'].filter(Boolean).join(' ') ||
              undefined
            }
          />
        </label>
        {isSignup && <p id="password-hint" className="hint">8 to 72 characters.</p>}
        {error && (
          <p id="auth-error" className="bad" role="alert">
            {error}
          </p>
        )}
        <button type="submit" aria-disabled={busy}>
          {busy ? 'Please wait…' : isSignup ? 'Sign up' : 'Log in'}
        </button>
        {/* Log-in only: a passkey is added to an existing account, never used to sign up.
            type="button", so it never submits the form or asks for the empty fields. */}
        {!isSignup && passkeysSupported && (
          <button
            type="button"
            className="secondary"
            aria-disabled={busy}
            onClick={() => attempt(() => dispatch(passkeyLogin()).unwrap())}
          >
            Log in with a passkey
          </button>
        )}
      </form>
      <button
        type="button"
        className="link"
        onClick={() => {
          setMode(isSignup ? 'login' : 'signup')
          setError(null)
        }}
      >
        {isSignup ? 'Have an account? Log in' : 'No account yet? Sign up'}
      </button>
    </section>
  )
}
