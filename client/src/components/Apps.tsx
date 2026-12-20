// The apps view: add an app, scan it, filter its report, reopen past scans. Scan state stays here, not in Redux.
import { useEffect, useState, type FormEvent } from 'react'
import { useAppDispatch, useAppSelector } from '../store'
import { api } from '../store/api'
import { addApp, fetchApps, removeApp } from '../store/appsSlice'

// One scan as POST /api/apps/:id/scans returns it, or as GET /api/apps/:id/scans/:scanId reopens
// it (card 8). Headers findings carry the header name; secrets findings carry the file, the line
// and the masked value; Supabase findings carry the table name (its title already says it).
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
type CheckName = Finding['check_type']
// 'skipped': only the Supabase check, when the app has no Supabase project (not a failure).
type CheckOutcome = 'done' | 'failed' | 'not_run' | 'skipped'
type ScanResult = {
  scan: {
    id: string
    // 'running' and 'interrupted' come only on a reopened scan: still running, or cut off by a
    // server restart. The server decides which (SCAN_STATUS in server/src/routes/apps.js).
    status: 'running' | 'interrupted' | 'done' | 'failed'
    error: string | null
    // score: 0 to 100, or null when a check failed or did not run (see server/src/score.js).
    // Optional: an API from before card 6 sends none.
    score?: number | null
    started_at: string
  }
  // null on a scan from before card 7, which saved no result per check.
  checks: Record<CheckName, CheckOutcome> | null
  findings: Finding[]
}
// The AI summary of a scan: being written, the summary, or null when there is none.
type Summary = 'writing' | { text: string; steps: string[] } | null
// Per app, the report shown under it: a scan running, a saved scan being opened (its id), the
// report, or why the request itself failed.
type ScanState = { running: true } | { opening: string } | { result: ScanResult; summary: Summary } | { error: string }
// One line of an app's scan history, as GET /api/apps/:id/scans returns it.
type ScanRow = { id: string; status: ScanResult['scan']['status']; score: number | null; started_at: string }
// Per app, its open "Past scans" list: the scans, loading, or why they could not be loaded.
type History = ScanRow[] | 'loading' | { error: string }

// The three checks in the order the report shows them, with the name each is shown under.
const CHECKS: CheckName[] = ['headers', 'secrets', 'supabase']
const CHECK_NAMES: Record<CheckName, string> = {
  headers: 'Security headers',
  secrets: 'Secrets in the repo',
  supabase: 'Supabase tables',
}
// The line for a check that ran and found nothing.
const ALL_GOOD: Record<CheckName, string> = {
  headers: 'All security headers are in place.',
  secrets: 'No known key formats found in the repo.',
  supabase: 'No readable tables found. (A table with row-level security on and an empty table look the same.)',
}
// Most serious first, for sorting the findings within each check.
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low']

// A scan's start time in the browser's time zone, like "10 Dec 2026, 14:03".
const when = (iso: string) => new Date(iso).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })

// True while this app is still waiting for this saved scan to open, so a late answer for a scan
// the user has since moved away from is dropped.
const isOpening = (state: ScanState | undefined, scanId: string) =>
  !!state && 'opening' in state && state.opening === scanId

// The logged-in user's apps: the "add an app" form and the list.
// App renders this only when someone is logged in.
export function Apps() {
  const dispatch = useAppDispatch()
  const { list, loaded, loadError } = useAppSelector((state) => state.apps)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [removeError, setRemoveError] = useState<string | null>(null)
  // Per app, the report shown under it: the scan just run, or a saved one opened from its past
  // scans. Saved scans are loaded from the server (card 8), so a reload loses only which was open.
  const [scans, setScans] = useState<Record<string, ScanState>>({})
  // Per app, its "Past scans" list while it is open; no entry means closed.
  const [history, setHistory] = useState<Record<string, History>>({})
  // Per app: whether "I confirm this app is mine" is ticked. The secrets and Supabase checks
  // only run when it is; the server stores the choice with the scan and refuses them without it.
  const [confirmed, setConfirmed] = useState<Record<string, boolean>>({})
  // Per app: the severities and checks its report filter hides. No entry means nothing hidden.
  // Kept while the page is open, also when another of the app's scans is opened; a reload clears it.
  const [hidden, setHidden] = useState<Record<string, string[]>>({})

  // Hide or show one severity or check in an app's report.
  function toggleHidden(id: string, value: string) {
    setHidden((h) => {
      const now = h[id] ?? []
      return { ...h, [id]: now.includes(value) ? now.filter((v) => v !== value) : [...now, value] }
    })
  }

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
    // The new scan heads the "Past scans" list, if that is open.
    loadHistory(id)
    await askSummary(id, result)
  }

  // Ask for a scan's AI summary and show it with the report. The server returns a stored summary
  // without calling the AI, and calls it at most once per scan, so a fresh scan and a reopened one
  // use this same request.
  async function askSummary(id: string, result: ScanResult) {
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
      // Drop it if another scan of this app has been run or opened since. Matched by scan id, not by
      // object, because reopening the same scan makes a new result object for it.
      if (!(now && 'result' in now && now.result.scan.id === result.scan.id)) return s
      // Reopening a scan while its summary is still being written sends a second request, which
      // gets null (the first holds the claim). Whichever answer comes last, a real summary stays.
      if (!summary && now.summary && now.summary !== 'writing') return s
      return { ...s, [id]: { result: now.result, summary } }
    })
  }

  // Open a saved scan's report under its app. A stored summary comes with it; without one, the
  // page asks the summary route once, as after a fresh scan.
  // A scan opened while it is still running is not polled; opening it again shows where it got to.
  async function onOpen(id: string, scanId: string) {
    // Not while this app is scanning: the report slot holds that scan, and replacing it would
    // also re-enable the Scan button mid-scan.
    if (scans[id] && 'running' in scans[id]) return
    setScans((s) => ({ ...s, [id]: { opening: scanId } }))
    let report: ScanResult & { summary: Summary }
    try {
      report = await api<ScanResult & { summary: Summary }>(`/api/apps/${id}/scans/${scanId}`)
    } catch (err) {
      const error = (err as Error).message
      setScans((s) => (isOpening(s[id], scanId) ? { ...s, [id]: { error } } : s))
      return
    }
    const { summary, ...result } = report
    setScans((s) => (isOpening(s[id], scanId) ? { ...s, [id]: { result, summary: summary ?? 'writing' } } : s))
    // If the user has moved on, askSummary drops the answer; the request itself is harmless.
    if (!summary) await askSummary(id, result)
  }

  // Load an app's past scans into its list. The answer is kept only while the list is open.
  async function loadHistory(id: string) {
    try {
      const { scans: rows } = await api<{ scans: ScanRow[] }>(`/api/apps/${id}/scans`)
      setHistory((h) => (id in h ? { ...h, [id]: rows } : h))
    } catch (err) {
      const error = (err as Error).message
      setHistory((h) => (id in h ? { ...h, [id]: { error } } : h))
    }
  }

  // Open or close an app's "Past scans" list.
  function toggleHistory(id: string) {
    if (history[id]) {
      setHistory((h) => {
        const next = { ...h }
        delete next[id]
        return next
      })
      return
    }
    setHistory((h) => ({ ...h, [id]: 'loading' }))
    loadHistory(id)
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
                  <button
                    type="button"
                    className="secondary"
                    aria-expanded={history[app.id] !== undefined}
                    onClick={() => toggleHistory(app.id)}
                  >
                    Past scans
                  </button>
                  <button type="button" className="secondary" onClick={() => onRemove(app.id, app.live_url)}>
                    Remove
                  </button>
                </div>
                {history[app.id] && (
                  <ScanHistory
                    history={history[app.id]}
                    openId={openScanId(scans[app.id])}
                    scanning={!!scans[app.id] && 'running' in scans[app.id]}
                    onOpen={(scanId) => onOpen(app.id, scanId)}
                  />
                )}
                <ScanOutcome
                  state={scans[app.id]}
                  hidden={hidden[app.id] ?? []}
                  onToggle={(value) => toggleHidden(app.id, value)}
                />
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  )
}

// The id of the scan whose report is open, or opening, under an app.
function openScanId(state?: ScanState) {
  if (state && 'opening' in state) return state.opening
  if (state && 'result' in state) return state.result.scan.id
  return undefined
}

// An app's past scans, newest first. Choosing one opens its report below the list; not while the
// app is scanning (onOpen refuses then too).
function ScanHistory(props: { history: History; openId?: string; scanning: boolean; onOpen: (scanId: string) => void }) {
  const { history, openId, scanning, onOpen } = props
  if (history === 'loading') return <p className="hint">Loading past scans…</p>
  if ('error' in history) {
    return (
      <p className="bad" role="alert">
        Could not load past scans: {history.error}
      </p>
    )
  }
  if (history.length === 0) return <p className="hint">No scans yet.</p>
  return (
    <ul className="history">
      {history.map((row) => (
        <li key={row.id}>
          <button
            type="button"
            className="link"
            aria-current={row.id === openId ? 'true' : undefined}
            aria-disabled={scanning || undefined}
            onClick={() => onOpen(row.id)}
          >
            {when(row.started_at)}: {scanLabel(row)}
          </button>
        </li>
      ))}
    </ul>
  )
}

// How one scan sums up in the history list.
function scanLabel({ status, score }: ScanRow) {
  if (typeof score === 'number') return `Score ${score} / 100`
  if (status === 'interrupted') return 'Interrupted'
  if (status === 'running') return 'Running'
  return 'No score'
}

// Why a scan has no score, shown after "No score:". A fresh scan lacks one only when a check did not
// complete; a reopened one can also have been cut off, still be running, or be older than the score.
function noScoreReason(scan: ScanResult['scan'], incomplete: CheckName[]) {
  if (scan.status === 'interrupted') return 'the scan was interrupted, probably by a server restart. Scan again.'
  if (scan.status === 'running') return 'this scan is still running.'
  if (incomplete.length > 0) {
    const names = new Intl.ListFormat('en').format(incomplete.map((check) => (check === 'supabase' ? 'Supabase' : check)))
    return `the ${names} ${incomplete.length === 1 ? 'check' : 'checks'} did not complete.`
  }
  if (scan.status === 'failed') return 'the scan could not finish.'
  return 'this scan is from before LaunchCheck scored scans.'
}

// The report of one scan under its app: one view for a scan just run and a saved scan reopened.
// When it ran, the score (or why there is none), why a check failed or did not run (if any), then
// each check with its result and its findings, and last the AI summary of it all.
// A failed check never hides another check's findings.
// The filter (hidden severities and checks) narrows only the findings shown; the score, the error
// line and the AI summary always cover every finding.
function ScanOutcome(props: { state?: ScanState; hidden: string[]; onToggle: (value: string) => void }) {
  const { state, onToggle } = props
  if (!state || 'running' in state) return null
  if ('opening' in state) return <p className="hint">Opening the report…</p>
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
  // The checks that kept this scan from a score; the reason for each is in scan.error below.
  const incomplete = CHECKS.filter((check) => checks?.[check] === 'failed' || checks?.[check] === 'not_run')
  // The filter applies only where its buttons show: a report with no findings shows every check,
  // even if the app's filter hides some (set on another of its scans).
  const hidden = findings.length > 0 ? props.hidden : []
  return (
    <>
      <p className="hint">Scan of {when(scan.started_at)}</p>
      <p className="score">{hasScore ? `Score: ${scan.score} / 100` : `No score: ${noScoreReason(scan, incomplete)}`}</p>
      {scan.error && (
        <p className="bad" role="alert">
          {scan.error}
        </p>
      )}
      {findings.length > 0 && <ReportFilters hidden={hidden} onToggle={onToggle} />}
      {hidden.length > 0 && (
        <p className="hint">Filtered: the score and the AI summary still cover every finding.</p>
      )}
      {CHECKS.filter((check) => !hidden.includes(check)).map((check) => (
        <CheckResult
          key={check}
          check={check}
          outcome={checks?.[check]}
          findings={findings.filter((f) => f.check_type === check)}
          hidden={hidden}
        />
      ))}
      {/* Only with findings: a scan whose results could not be saved also has no checks, and no findings. */}
      {!checks && findings.length > 0 && (
        <p className="hint">
          This scan was saved before LaunchCheck kept each check's result, so only its findings are shown.
        </p>
      )}
      <AiSummary summary={state.summary} hasScore={hasScore} hasFindings={findings.length > 0} />
    </>
  )
}

// One check in a report: its name, how it ended, and its findings, most serious first.
// A check with no result (a scan from before card 7) and no findings is left out.
// Findings of a hidden severity are not listed; every line about how the check ended uses all of them,
// so a filter never turns a check with findings into "all good".
function CheckResult(props: { check: CheckName; outcome?: CheckOutcome; findings: Finding[]; hidden: string[] }) {
  const { check, outcome, findings, hidden } = props
  if (!outcome && findings.length === 0) return null
  // sort is stable, so findings of the same severity keep the order they came in.
  const sorted = findings
    .filter((f) => !hidden.includes(f.severity))
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
  const hiddenCount = findings.length - sorted.length
  return (
    <div>
      <h3>{CHECK_NAMES[check]}</h3>
      {/* "All good" only for a check that actually ran and found nothing. */}
      {outcome === 'done' && findings.length === 0 && <p className="good">{ALL_GOOD[check]}</p>}
      {outcome === 'failed' && (
        <p className="bad">
          Did not complete; the reason is above.{findings.length > 0 && ' It found these before it stopped:'}
        </p>
      )}
      {outcome === 'not_run' && <p className="hint">Not run; the reason is above.</p>}
      {outcome === 'skipped' && <p className="hint">Skipped: no project added.</p>}
      {hiddenCount > 0 && (
        <p className="hint">
          {hiddenCount} {hiddenCount === 1 ? 'finding' : 'findings'} hidden by the filter.
        </p>
      )}
      {sorted.length > 0 && (
        <ul className="findings">
          {sorted.map((f, i) => (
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
    </div>
  )
}

// The report filter: one toggle button per severity and per check, pressed while its findings show.
// All pressed at first; clicking one hides those findings, clicking again shows them.
function ReportFilters(props: { hidden: string[]; onToggle: (value: string) => void }) {
  const { hidden, onToggle } = props
  const toggle = (value: string, label: string) => (
    <button
      key={value}
      type="button"
      className="toggle"
      aria-pressed={!hidden.includes(value)}
      onClick={() => onToggle(value)}
    >
      {label}
    </button>
  )
  return (
    <div className="row filters" role="group" aria-label="Show findings">
      <span className="hint">Show:</span>
      {SEVERITY_ORDER.map((severity) => toggle(severity, severity[0].toUpperCase() + severity.slice(1)))}
      {CHECKS.map((check) => toggle(check, CHECK_NAMES[check]))}
    </div>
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
