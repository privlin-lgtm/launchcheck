import { useEffect, useState, type FormEvent } from 'react'
import { useAppDispatch, useAppSelector } from '../store'
import { api } from '../store/api'
import { addApp, fetchApps, removeApp } from '../store/appsSlice'

// One scan as POST /api/apps/:id/scans returns it. Headers findings carry the header name;
// secrets findings carry the file, the line and the masked value; Supabase findings carry
// the table name (its title already says it).
type Finding = {
  check_type: 'headers' | 'secrets' | 'supabase'
  severity: string
  title: string
  details: {
    header?: string
    value?: string | null
    file?: string | null
    line?: number | null
    match?: string | null
    table?: string
  }
}
// 'skipped': only the Supabase check, when the app has no Supabase project (not a failure).
type CheckOutcome = 'done' | 'failed' | 'not_run' | 'skipped'
type ScanResult = {
  // score: 0 to 100, or null when a check failed or did not run (see server/src/score.js).
  // Optional: an API from before card 6 sends none.
  scan: { id: string; status: 'done' | 'failed'; error: string | null; score?: number | null }
  checks: { headers: CheckOutcome; secrets: CheckOutcome; supabase: CheckOutcome }
  findings: Finding[]
}
// The AI summary of a scan: being written, the summary, or null when there is none.
type Summary = 'writing' | { text: string; steps: string[] } | null
// Per app: still running, the result, or why the request itself failed.
type ScanState = { running: true } | { result: ScanResult; summary: Summary } | { error: string }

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
  // Per app: whether "I confirm this app is mine" is ticked. The secrets and Supabase checks
  // only run when it is; the server stores the choice with the scan and refuses them without it.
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
    const field = (name: string) => String(form.get(name) ?? '')
    // Empty Supabase fields mean "no Supabase project"; the server checks they come together.
    const app = {
      repo_url: field('repo_url'),
      live_url: field('live_url'),
      supabase_url: field('supabase_url'),
      supabase_key: field('supabase_key'),
      supabase_tables: field('supabase_tables'),
    }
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
    let result: ScanResult
    try {
      result = await api<ScanResult>(`/api/apps/${id}/scans`, {
        method: 'POST',
        body: { confirm_repo: confirmed[id] === true },
      })
    } catch (err) {
      setScans((s) => ({ ...s, [id]: { error: (err as Error).message } }))
      return
    }
    // Show the score and the findings now; the AI summary is a separate request and can take a while.
    setScans((s) => ({ ...s, [id]: { result, summary: 'writing' } }))
    let summary: Summary = null
    try {
      const path = `/api/apps/${id}/scans/${result.scan.id}/summary`
      summary = (await api<{ summary: Summary }>(path, { method: 'POST' })).summary
    } catch (err) {
      // The scan is complete without it, so the page only says the summary is missing.
      console.error('AI summary:', err)
    }
    setScans((s) => {
      const now = s[id]
      // Drop it if a newer scan of this app has started since.
      return now && 'result' in now && now.result === result ? { ...s, [id]: { result, summary } } : s
    })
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
          <fieldset className="stack">
            <legend>Supabase project (optional)</legend>
            <label>
              Project URL
              <input
                name="supabase_url"
                type="url"
                inputMode="url"
                placeholder="https://abcdefghijklmnopqrst.supabase.co"
                aria-describedby="supabase-hint"
              />
            </label>
            <label>
              Publishable or anon key
              {/* Plain text on purpose: it is a public key, and a password-type field makes browsers
                  autofill the LaunchCheck log-in password here. */}
              <input
                name="supabase_key"
                type="text"
                autoComplete="off"
                spellCheck={false}
                maxLength={1000}
                placeholder="sb_publishable_..."
                aria-describedby="supabase-hint"
              />
            </label>
            <label>
              Table names to check
              <input
                name="supabase_tables"
                type="text"
                autoComplete="off"
                spellCheck={false}
                placeholder="customers, orders"
                aria-describedby="supabase-hint"
              />
            </label>
            <p id="supabase-hint" className="hint">
              Up to 20 tables, separated by commas. LaunchCheck asks each one for a single row with the public
              key and stores only the names of readable tables. Never enter a secret or service_role key.
            </p>
          </fieldset>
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
                {app.supabase_url && (
                  <span className="hint">
                    Supabase: {new URL(app.supabase_url).hostname} ({app.supabase_tables?.join(', ')})
                  </span>
                )}
                <label className="check">
                  <input
                    type="checkbox"
                    checked={confirmed[app.id] === true}
                    onChange={(e) => setConfirmed((c) => ({ ...c, [app.id]: e.target.checked }))}
                  />
                  I confirm this app is mine (needed for the secrets and Supabase checks)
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

// The result of one scan under its app: the score (or why there is none), why a check failed
// or did not run (if any), an "all good" line for each check that ran clean, the findings, and
// last the AI summary of it all.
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
  // typeof, not !== null: an API from before card 6 sends no score at all.
  const hasScore = typeof scan.score === 'number'
  // "All good" only for a check that actually ran and found nothing.
  const clean = (check: Finding['check_type']) =>
    checks[check] === 'done' && !findings.some((f) => f.check_type === check)
  // The checks that kept this scan from a score; the reason for each is in scan.error below.
  const incomplete = (Object.keys(checks) as Finding['check_type'][]).filter(
    (check) => checks[check] === 'failed' || checks[check] === 'not_run',
  )
  return (
    <>
      {hasScore && <p className="score">Score: {scan.score} / 100</p>}
      {incomplete.length > 0 && (
        <p className="score">
          No score: the {new Intl.ListFormat('en').format(incomplete)} {incomplete.length === 1 ? 'check' : 'checks'}{' '}
          did not complete.
        </p>
      )}
      {scan.error && (
        <p className="bad" role="alert">
          {scan.error}
        </p>
      )}
      {clean('headers') && <p className="good">All security headers are in place.</p>}
      {clean('secrets') && <p className="good">No known key formats found in the repo.</p>}
      {clean('supabase') && (
        <p className="good">
          No readable tables found. (A table with row-level security on and an empty table look the same.)
        </p>
      )}
      {checks.supabase === 'skipped' && <p className="hint">Supabase check skipped: no project added.</p>}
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
      <AiSummary summary={state.summary} hasScore={hasScore} hasFindings={findings.length > 0} />
    </>
  )
}

// The AI summary of one scan, always as plain text: no HTML and no links, whatever the AI wrote.
// Without one, say so; a scan that has a score is complete without it, and the page says that too.
function AiSummary(props: { summary: Summary; hasScore: boolean; hasFindings: boolean }) {
  const { summary, hasScore, hasFindings } = props
  if (summary === 'writing') return <p className="hint">Writing the AI summary…</p>
  if (!summary) {
    return (
      <p className="hint">
        The AI summary isn't available right now.
        {hasScore && ' The findings and the score above are complete without it.'}
      </p>
    )
  }
  return (
    <div className="ai-summary">
      <p className="hint">
        AI summary.{' '}
        {hasFindings
          ? 'The checks found these problems; this only explains them.'
          : 'It only explains what the checks found.'}
      </p>
      <p>{summary.text}</p>
      {summary.steps.length > 0 && (
        <ol>
          {summary.steps.map((step, i) => (
            <li key={`${i}-${step}`}>{step}</li>
          ))}
        </ol>
      )}
    </div>
  )
}
