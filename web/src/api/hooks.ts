import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError } from './client'
import type { Job } from './types'

export function toError(e: unknown): ApiError {
  return e instanceof ApiError
    ? e
    : new ApiError(0, 'unexpected', e instanceof Error ? e.message : 'Something went wrong.')
}

export interface Resource<T> {
  data: T | undefined
  error: ApiError | undefined
  loading: boolean
  reload: () => void
}

interface Loaded<T> {
  key: string
  path: string
  data?: T
  error?: ApiError
}

/** Loads a path. Passing null loads nothing. */
export function useResource<T>(path: string | null): Resource<T> {
  const [turn, setTurn] = useState(0)
  const [state, setState] = useState<Loaded<T>>()
  const key = `${turn} ${path}`
  useEffect(() => {
    if (path === null) return
    const stop = new AbortController()
    api<T>(path, { signal: stop.signal }).then(
      (data) => {
        if (!stop.signal.aborted) setState({ key, path, data })
      },
      (e: unknown) => {
        if (!stop.signal.aborted) setState({ key, path, error: toError(e) })
      },
    )
    return () => stop.abort()
  }, [path, key])
  // A reload keeps the old data on screen, so forms on the page keep their state.
  const current = state?.key === key || (state?.path === path && state?.data) ? state : undefined
  return {
    data: current?.data,
    error: current?.error,
    loading: path !== null && current === undefined,
    reload: useCallback(() => setTurn((n) => n + 1), []),
  }
}

export interface Pages<R> {
  rows: R[]
  total: number | undefined
  error: ApiError | undefined
  loading: boolean
  more: (() => void) | undefined
  reload: () => void
}

/** Loads a list page by page. pick extracts the rows and the next position. */
export function usePages<T, R>(
  path: string,
  pick: (reply: T) => { rows: R[] | null; next: string | number; total?: number },
): Pages<R> {
  const [turn, setTurn] = useState(0)
  const key = `${turn} ${path}`
  const [state, setState] = useState<{
    key: string
    rows: R[]
    next: string
    total?: number | undefined
    error?: ApiError | undefined
  }>()
  const [at, setAt] = useState({ key, next: '', attempt: 0 })
  const picker = useRef(pick)
  useEffect(() => {
    picker.current = pick
  })
  const next = at.key === key ? at.next : ''
  const attempt = at.attempt
  useEffect(() => {
    const stop = new AbortController()
    api<T>(path.replace('{next}', encodeURIComponent(next)), { signal: stop.signal }).then(
      (reply) => {
        if (stop.signal.aborted) return
        const p = picker.current(reply)
        setState((old) => ({
          key,
          rows: next !== '' && old?.key === key ? [...old.rows, ...(p.rows ?? [])] : (p.rows ?? []),
          next: p.next ? String(p.next) : '',
          total: p.total,
        }))
      },
      (e: unknown) => {
        if (!stop.signal.aborted)
          setState((old) => ({
            key,
            rows: old?.key === key ? old.rows : [],
            next, // the same page can be asked for again
            error: toError(e),
          }))
      },
    )
    return () => stop.abort()
  }, [path, key, next, attempt])
  const now = state?.key === key ? state : undefined
  return {
    rows: now?.rows ?? [],
    total: now?.total,
    error: now?.error,
    loading: now === undefined,
    more: now?.next ? () => setAt({ key, next: now.next, attempt: attempt + 1 }) : undefined,
    reload: useCallback(() => setTurn((n) => n + 1), []),
  }
}

export type JobKind = 'inspection' | 'snapshot' | 'comparison'

export interface JobControl {
  job: Job | undefined
  error: ApiError | undefined
  running: boolean
  start: (path: string, body: unknown) => void
  cancel: () => void
}

/** Starts background work and follows it until it ends. Work of the same kind
 *  that is already running, for example from before a page change, is adopted. */
export function useJob(kind: JobKind, onDone: (job: Job) => void, interval = 400): JobControl {
  const [job, setJob] = useState<Job>()
  const [error, setError] = useState<ApiError>()
  const [sending, setSending] = useState(false)
  // The request being sent. Its ID is known before the server answers.
  const request = useRef<{ id: string; stop: AbortController }>(undefined)
  const done = useRef(onDone)
  useEffect(() => {
    done.current = onDone
  })
  useEffect(() => () => request.current?.stop.abort(), [])

  useEffect(() => {
    const stop = new AbortController()
    api<{ jobs: Job[] }>('jobs', { signal: stop.signal }).then(
      ({ jobs }) => {
        const found = jobs.find((j) => j.kind === kind && j.state === 'running')
        if (found && !request.current && !stop.signal.aborted) setJob((old) => old ?? found)
      },
      () => undefined, // starting new work still reports every problem
    )
    return () => stop.abort()
  }, [kind])

  const id = job?.id
  const active = job?.state === 'running'
  useEffect(() => {
    if (!id || !active) return
    let stopped = false
    let timer: number | undefined
    const again = () => {
      timer = window.setTimeout(() => void poll(), interval)
    }
    const poll = async () => {
      try {
        const j = await api<Job>(`jobs/${id}`)
        if (stopped) return
        setJob(j)
        setError(j.error ? new ApiError(0, j.error.code, j.error.message) : undefined)
        if (j.state === 'succeeded') done.current(j)
        if (j.state === 'running') again()
      } catch (e) {
        if (stopped) return
        const err = toError(e)
        setError(err)
        if (err.status === 401 || err.status === 404) setJob(undefined)
        else again() // the work goes on, so keep asking
      }
    }
    timer = window.setTimeout(() => void poll(), interval / 4)
    return () => {
      stopped = true
      window.clearTimeout(timer)
    }
  }, [id, active, interval])

  const start = useCallback((path: string, body: unknown) => {
    const mine = { id: crypto.randomUUID(), stop: new AbortController() }
    request.current = mine
    setError(undefined)
    setJob(undefined)
    setSending(true)
    api<Job>(`${path}${path.includes('?') ? '&' : '?'}job=${mine.id}`, {
      method: 'POST',
      body,
      signal: mine.stop.signal,
    })
      .then(
        (j) => {
          if (request.current === mine) setJob(j)
        },
        (e: unknown) => {
          if (!mine.stop.signal.aborted) setError(toError(e))
        },
      )
      .finally(() => {
        if (request.current !== mine) return
        request.current = undefined
        setSending(false)
      })
  }, [])

  const cancel = useCallback(() => {
    const sent = request.current
    request.current = undefined
    sent?.stop.abort()
    setSending(false)
    const target = sent?.id ?? id
    if (!target) return
    const stop = async () => {
      try {
        await api(`jobs/${target}`, { method: 'DELETE' })
        // The work may have ended just before. The server knows.
        const j = await api<Job>(`jobs/${target}`)
        setJob(j)
        if (j.state === 'succeeded') done.current(j)
      } catch (e) {
        const err = toError(e)
        if (err.status === 404 && sent) setJob({ ...neverStarted, id: target, kind })
        else setError(err)
      }
    }
    void stop()
  }, [id, kind])
  return { job, error, running: sending || active, start, cancel }
}

const neverStarted = { label: '', state: 'cancelled', done: 0, started_at: '' } as const
