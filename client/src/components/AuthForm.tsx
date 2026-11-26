import { useState, type FormEvent } from 'react'
import { useAppDispatch } from '../store'
import { login, signup } from '../store/authSlice'

// One form for both log-in and sign-up; a button switches between them.
// On success the Redux user is set and App swaps this form for the logged-in view.
export function AuthForm() {
  const dispatch = useAppDispatch()
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const isSignup = mode === 'signup'

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    // Ignore repeat submits while one is running. The button uses aria-disabled rather
    // than disabled, so keyboard focus stays on it.
    if (busy) return
    const form = new FormData(event.currentTarget)
    const creds = { email: String(form.get('email')), password: String(form.get('password')) }
    setBusy(true)
    setError(null)
    try {
      // unwrap() turns a rejected thunk into a thrown error carrying the server's message.
      await dispatch(isSignup ? signup(creds) : login(creds)).unwrap()
    } catch (err) {
      setError((err as { message?: string }).message ?? 'Something went wrong. Try again.')
    } finally {
      setBusy(false)
    }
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
