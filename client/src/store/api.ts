// Call the API and return its JSON answer. With a body, it is sent as JSON (POST by default).
// The login cookie goes along automatically: same origin (Vite proxy locally, Vercel rewrite live).
// On failure, throw the server's own error message so the page can show it.
export async function api<T>(
  path: string,
  { method = 'GET', body }: { method?: string; body?: object } = {},
): Promise<T> {
  const res = await fetch(path, {
    method: body && method === 'GET' ? 'POST' : method,
    headers: body && { 'content-type': 'application/json' },
    body: body && JSON.stringify(body),
  })
  if (res.status === 204) return undefined as T
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.error ?? `Request failed (${res.status})`)
  return data as T
}
