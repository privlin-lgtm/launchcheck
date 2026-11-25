import { useEffect, useState } from 'react'

// Shape of the API's /api/health answer.
type Health = { api: string; db: string; reason?: string }

// Placeholder home page. It calls the API health check, so one look proves
// that browser, API and database are connected (locally and after deploy).
function App() {
  const [health, setHealth] = useState<Health | null>(null)
  const [error, setError] = useState<string | null>(null)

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
