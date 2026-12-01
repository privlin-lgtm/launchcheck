import { useEffect, useState, type FormEvent } from 'react'
import { useAppDispatch, useAppSelector } from '../store'
import { api } from '../store/api'
import { addApp, fetchApps, removeApp } from '../store/appsSlice'

// One scan as POST /api/apps/:id/scans returns it. Headers findings carry the header name;
// secrets findings carry the file, the line and the masked value.
type Finding = {
  check_type: 'headers' | 'secrets'
  severity: string
  title: string
  details: { header?: string; value?: string | null; file?: string | null; line?: number | null; match?: string | null }
}
type CheckOutcome = 'done' | 'failed' | 'not_run'
type ScanResult = {
  scan: { status: 'done' | 'failed'; error: string | null }
  checks: { headers: CheckOutcome; secrets: CheckOutcome }
  findings: Finding[]
}
// Per app: still running, the result, or why the request itself failed.
type ScanState = { running: true } | { result: ScanResult } | { error: string }

// The logged-in user's apps: the "add an app" form and the list.
// App renders this only when someone is logged in.
export function Apps() {
  const dispatch = useAppDispatch()
  const { list, loaded, loadError } = useAppSelector((state) => state.apps)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [removeError, setRemoveError] = useState<string | null>(null)
  // shortcut: the latest scan result lives only in this component until the report page
  // (card 8) loads saved scans; the scans and findings are already saved on the server.
  const [scans, setScans] = useState<Record<string, ScanState>>({})
  // Per app: whether "I confirm this repo is mine" is ticked. The secrets check only runs
  // when it is; the server stores the choice with the scan and refuses the check without it.
  const [confirmed, setConfirmed] = useState<Record<string, boolean>>({})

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

  async function onScan(id: string) {
    if (scans[id] && 'running' in scans[id]) return
    setScans((s) => ({ ...s, [id]: { running: true } }))
    try {
      const result = await api<ScanResult>(`/api/apps/${id}/scans`, {
        method: 'POST',
        body: { confirm_repo: confirmed[id] === true },
      })
      setScans((s) => ({ ...s, [id]: { result } }))
    } catch (err) {
      setScans((s) => ({ ...s, [id]: { error: (err as Error).message } }))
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
                <label className="check">
                  <input
                    type="checkbox"
                    checked={confirmed[app.id] === true}
                    onChange={(e) => setConfirmed((c) => ({ ...c, [app.id]: e.target.checked }))}
                  />
                  I confirm this repo is mine (needed for the secrets check)
                </label>
                <div className="row">
                  <button
                    type="button"
                    aria-disabled={scans[app.id] && 'running' in scans[app.id]}
                    onClick={() => onScan(app.id)}
                  >
                    {scans[app.id] && 'running' in scans[app.id] ? 'Scanning…' : 'Scan'}
                  </button>
                  <button type="button" className="secondary" onClick={() => onRemove(app.id, app.live_url)}>
                    Remove
                  </button>
                </div>
                <ScanOutcome state={scans[app.id]} />
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  )
}

// The result of one scan under its app: why a check failed or did not run (if any),
// an "all good" line for each check that ran clean, then the findings.
// A failed check never hides the other check's findings.
function ScanOutcome({ state }: { state?: ScanState }) {
  if (!state || 'running' in state) return null
  if ('error' in state) {
    return (
      <p className="bad" role="alert">
        {state.error}
      </p>
    )
  }
  const { scan, checks, findings } = state.result
  // "All good" only for a check that actually ran and found nothing.
  const clean = (check: 'headers' | 'secrets') =>
    checks[check] === 'done' && !findings.some((f) => f.check_type === check)
  return (
    <>
      {scan.error && (
        <p className="bad" role="alert">
          {scan.error}
        </p>
      )}
      {clean('headers') && <p className="good">All security headers are in place.</p>}
      {clean('secrets') && <p className="good">No known key formats found in the repo.</p>}
      {findings.length > 0 && (
        <ul className="findings">
          {findings.map((f, i) => (
            // Two secrets can share a title (the same key type twice), so the index is part of the key.
            <li key={`${i}-${f.title}`}>
              <span className={`severity ${f.severity}`}>{f.severity}</span> {f.title}
              {f.details.file && (
                <span className="hint">
                  {' '}
                  in {f.details.file}
                  {f.details.line ? `:${f.details.line}` : ''}
                  {f.details.match ? ` (${f.details.match})` : ''}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </>
  )
}
