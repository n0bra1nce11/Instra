const KEY = 'instra.key'

export class ApiError extends Error {
  readonly code: string
  readonly status: number
  readonly details: unknown
  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message)
    this.status = status
    this.code = code
    this.details = details
  }
}

// The key is one of two session secrets. The other is a cookie that scripts
// cannot read. sessionStorage is separate for each port, unlike cookies.
export const hasKey = () => sessionStorage.getItem(KEY) !== null
export const forgetKey = () => sessionStorage.removeItem(KEY)

let onSignedOut: () => void = () => undefined
export function whenSignedOut(f: () => void) {
  onSignedOut = f
}

async function problem(r: Response): Promise<ApiError> {
  try {
    const { error } = (await r.json()) as {
      error: { code: string; message: string; details?: unknown }
    }
    return new ApiError(r.status, error.code, error.message, error.details)
  } catch {
    return new ApiError(r.status, 'unexpected', `The server answered with status ${r.status}.`)
  }
}

export interface Request {
  method?: 'GET' | 'POST' | 'DELETE'
  body?: unknown
  signal?: AbortSignal
}

async function send(path: string, { method = 'GET', body, signal }: Request): Promise<Response> {
  const headers: Record<string, string> = { 'X-Instra-Key': sessionStorage.getItem(KEY) ?? '' }
  const init: RequestInit = { method, headers, cache: 'no-store' }
  if (signal) init.signal = signal
  if (body instanceof Blob) {
    headers['Content-Type'] = 'application/octet-stream'
    init.body = body
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  let r: Response
  try {
    r = await fetch(`/api/v1/${path}`, init)
  } catch (e) {
    if (signal?.aborted) throw e
    throw new ApiError(
      0,
      'unreachable',
      'Instra is not answering. Check that instra ui is still running in your terminal.',
    )
  }
  if (r.ok) return r
  const err = await problem(r)
  if (r.status === 401 && err.code === 'unauthenticated') {
    forgetKey()
    onSignedOut()
  }
  throw err
}

export async function api<T>(path: string, request: Request = {}): Promise<T> {
  const r = await send(path, request)
  return (r.status === 204 ? undefined : await r.json()) as T
}

export async function apiFile(path: string): Promise<Blob> {
  return (await send(path, {})).blob()
}

/** Builds a query string and leaves out empty values. */
export function query(values: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(values)) if (v !== undefined && v !== '') q.set(k, String(v))
  const s = q.toString()
  return s ? `?${s}` : ''
}

/** Reads a sign-in token from the address and removes it from the history. */
export function takeToken(): string | null {
  const token = new URLSearchParams(location.hash.slice(1)).get('token')
  if (location.hash) history.replaceState(null, '', location.pathname + location.search)
  return token
}

export async function signIn(token: string): Promise<void> {
  const { key } = await api<{ key: string }>('session', { method: 'POST', body: { token } })
  sessionStorage.setItem(KEY, key)
}

export async function signOut(): Promise<void> {
  try {
    await api('session', { method: 'DELETE' })
  } finally {
    forgetKey()
    onSignedOut()
  }
}
