import { render } from '@testing-library/react'
import { BrowserRouter } from 'react-router'
import { vi } from 'vitest'
import { App } from '../app/App'

export interface Call {
  method: string
  path: string
  headers: Record<string, string>
  body: unknown
}
type Answer = unknown | ((call: Call) => unknown)

export class Fail {
  status: number
  code: string
  message: string
  details: unknown
  constructor(status: number, code: string, message: string, details?: unknown) {
    this.status = status
    this.code = code
    this.message = message
    this.details = details
  }
}

/** Answers API requests. Keys are "METHOD path", matched by longest prefix. */
export function serve(routes: Record<string, Answer>) {
  const calls: Call[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const call: Call = {
        method: init.method ?? 'GET',
        path: url.replace('/api/v1/', ''),
        headers: init.headers as Record<string, string>,
        body: typeof init.body === 'string' ? JSON.parse(init.body) : init.body,
      }
      calls.push(call)
      const key = Object.keys(routes)
        .filter((k) => `${call.method} ${call.path}`.startsWith(k))
        .sort((a, b) => b.length - a.length)[0]
      let answer = key === undefined ? new Fail(404, 'not_found', `no route ${url}`) : routes[key]
      if (typeof answer === 'function') answer = (answer as (c: Call) => unknown)(call)
      answer = await answer
      if (answer instanceof Fail)
        return Response.json(
          { error: { code: answer.code, message: answer.message, details: answer.details } },
          { status: answer.status },
        )
      return answer === undefined ? new Response(null, { status: 204 }) : Response.json(answer)
    }),
  )
  return calls
}

export function open(path: string, signedIn = true) {
  if (signedIn) sessionStorage.setItem('instra.key', 'k')
  history.replaceState(null, '', path)
  return render(
    <BrowserRouter>
      <App />
    </BrowserRouter>,
  )
}
