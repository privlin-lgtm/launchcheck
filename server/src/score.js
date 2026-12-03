// The scan score (card 6): one number from 0 to 100 that the report and the AI summary use.
// Each finding takes points off 100 by its severity. The severity itself is set by the check
// that made the finding (checks/headers.js, checks/secrets.js, checks/supabase.js).
// Critical is 40 so that one open table or one live key puts any app below 70, whatever else
// is right; a page with no security headers at all comes to 50.
export const SEVERITY_POINTS = { critical: 40, high: 20, medium: 8, low: 3 };

// findings: the scan's findings ({ severity }); checks: each check's outcome, as the scan route
// returns them ('done', 'failed', 'not_run' or 'skipped').
// Returns null (no score) if any check failed or did not run: a half scan must never look clean.
// A skipped check (no Supabase project added) has nothing to check, so it does not block the score.
export function scanScore(findings, checks) {
  if (Object.values(checks).some((outcome) => outcome === 'failed' || outcome === 'not_run')) return null;
  // No fallback for an unknown severity: the findings table only accepts these four, and the
  // findings and the score are saved in one statement, so a bad severity fails the whole save.
  const points = findings.reduce((sum, f) => sum + SEVERITY_POINTS[f.severity], 0);
  return Math.max(0, 100 - points);
}
