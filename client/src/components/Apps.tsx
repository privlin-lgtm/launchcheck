import { useEffect, useState, type FormEvent } from 'react'
import { useAppDispatch, useAppSelector } from '../store'
import { addApp, fetchApps, removeApp } from '../store/appsSlice'

// The logged-in user's apps: the "add an app" form and the list.
// App renders this only when someone is logged in.
export function Apps() {
  const dispatch = useAppDispatch()
  const { list, loaded, loadError } = useAppSelector((state) => state.apps)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [removeError, setRemoveError] = useState<string | null>(null)

  // Load the list when this view appears (after log-in or on page load).
  useEffect(() => {
    dispatch(fetchApps())
  }, [dispatch])

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    // Same pattern as AuthForm: aria-disabled keeps focus, this stops double submits.
    if (busy) return
    const formEl = event.currentTarget
    const form = new FormData(formEl)
    const app = { repo_url: String(form.get('repo_url')), live_url: String(form.get('live_url')) }
    setBusy(true)
    setError(null)
    try {
      await dispatch(addApp(app)).unwrap()
      formEl.reset()
    } catch (err) {
      setError((err as { message?: string }).message ?? 'Could not add the app. Try again.')
    } finally {
      setBusy(false)
    }
  }

  async function onRemove(id: string, liveUrl: string) {
    // Removing an app also deletes its scan history, so ask first.
    if (!window.confirm(`Remove ${liveUrl} and its scan history?`)) return
    setRemoveError(null)
    try {
      await dispatch(removeApp(id)).unwrap()
    } catch (err) {
      setRemoveError((err as { message?: string }).message ?? 'Could not remove the app. Try again.')
    }
  }

  return (
    <>
      <section className="card">
        <h2>Add an app</h2>
        <form className="stack" onSubmit={onSubmit}>
          <label>
            GitHub repo
            <input
              name="repo_url"
              type="url"
              inputMode="url"
              placeholder="https://github.com/you/your-app"
              required
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? 'add-app-error' : undefined}
            />
          </label>
          <label>
            Live URL
            <input
              name="live_url"
              type="url"
              inputMode="url"
              placeholder="https://your-app.vercel.app"
              maxLength={2048}
              required
              aria-invalid={error ? true : undefined}
              aria-describedby={['live-url-hint', error && 'add-app-error'].filter(Boolean).join(' ')}
            />
          </label>
          <p id="live-url-hint" className="hint">
            Only add apps you own. LaunchCheck only reads them; it never changes anything.
          </p>
          {error && (
            <p id="add-app-error" className="bad" role="alert">
              {error}
            </p>
          )}
          <button type="submit" aria-disabled={busy}>
            {busy ? 'Adding…' : 'Add app'}
          </button>
        </form>
      </section>

      <section className="card" aria-live="polite">
        <h2>Your apps</h2>
        {!loaded && <p>Loading your apps…</p>}
        {loadError && (
          <div role="alert">
            <p className="bad">Could not load your apps: {loadError}</p>
            <button type="button" onClick={() => dispatch(fetchApps())}>
              Try again
            </button>
          </div>
        )}
        {loaded && !loadError && list.length === 0 && <p>No apps yet. Add one above.</p>}
        {removeError && (
          <p className="bad" role="alert">
            {removeError}
          </p>
        )}
        {list.length > 0 && (
          <ul className="apps">
            {list.map((app) => (
              <li key={app.id}>
                <a href={app.live_url} target="_blank" rel="noreferrer">
                  {app.live_url}
                </a>
                <span className="hint">{app.repo_url}</span>
                <button type="button" onClick={() => onRemove(app.id, app.live_url)}>
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  )
}
