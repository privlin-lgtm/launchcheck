import { useEffect, useState } from 'react'
import { Apps } from './components/Apps'
import { AuthForm } from './components/AuthForm'
import { Passkeys } from './components/Passkeys'
import { useAppDispatch, useAppSelector } from './store'
import { fetchMe, logout } from './store/authSlice'

// Shape of the API's /api/health answer.
type Health = { api: string; db: string; reason?: string }

// Home page. Shows the log-in form or the logged-in user, plus the API health
// check, so one look proves that browser, API and database are connected.
function App() {
  const dispatch = useAppDispatch()
  const { user, checked, meError } = useAppSelector((state) => state.auth)
  const [health, setHealth] = useState<Health | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [logoutError, setLogoutError] = useState<string | null>(null)

  // Restore the login from the cookie on page load.
  useEffect(() => {
    dispatch(fetchMe())
  }, [dispatch])

  async function onLogout() {
    setLogoutError(null)
    try {
      await dispatch(logout()).unwrap()
    } catch (err) {
      setLogoutError((err as { message?: string }).message ?? 'Log-out failed. Try again.')
    }
  }

  // Ask once on load whether the API and the database are up. Plain fetch, not api(): when the
  // database is down the API answers 503 with { db: 'down', reason }, and the page shows that body.
  useEffect(() => {
    fetch('/api/health')
      .then(async (res) => {
        const body = (await res.json()) as Health
        setHealth(body)
      })
      .catch((err: Error) => setError(`API unreachable: ${err.message}`))
  }, [])

  return (
    <main className="container">
      <h1>LaunchCheck</h1>
      <p>Pre-launch safety checks for AI-built web apps.</p>

      {!checked && <p>Checking your login…</p>}
      {meError && (
        <div className="card" role="alert">
          <p className="bad">Could not check your login: {meError}</p>
          <button type="button" onClick={() => dispatch(fetchMe())}>
            Try again
          </button>
        </div>
      )}
      {checked && !user && <AuthForm />}
      {user && (
        <section className="card">
          <h2>Your account</h2>
          <p>Logged in as {user.email}</p>
          {logoutError && (
            <p className="bad" role="alert">
              {logoutError}
            </p>
          )}
          <button type="button" onClick={onLogout}>
            Log out
          </button>
          <Passkeys />
        </section>
      )}
      {/* key: a different user gets a fresh component, so their own list loads. */}
      {user && <Apps key={user.id} />}

      <section className="card" aria-live="polite">
        <h2>System status</h2>
        {error && <p className="bad">{error}</p>}
        {!error && !health && <p>Checking…</p>}
        {health && (
          <ul>
            <li>API: {health.api}</li>
            <li className={health.db === 'ok' ? 'good' : 'bad'}>
              Database: {health.db}
              {health.reason && ` (${health.reason})`}
            </li>
          </ul>
        )}
      </section>
    </main>
  )
}

export default App
