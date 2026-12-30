import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import type { Overview } from '../api/types'
import { evidence, overview, reply, row, snapshot, snaps, summary } from '../test/data'
import { Fail, open, serve, type Call } from '../test/server'

const never = () => new Promise(() => undefined)
const evidencePage = { evidence: [evidence], next: 0, total: 1 }

describe.each([
  ['/', 'overview'],
  ['/assessments', 'assessments'],
  ['/packages', 'assessments'],
  ['/findings', 'findings'],
  ['/snapshots', 'snapshots'],
  ['/changes', 'snapshots'],
  ['/rules', 'rules'],
  ['/settings', 'settings'],
  ['/assessments/assessment-001', 'assessments/assessment-001'],
  ['/snapshots/snapshot-002', 'snapshots/snapshot-002'],
])('%s', (path, api) => {
  it('shows loading', async () => {
    serve({ 'GET ': never })
    open(path)
    expect((await screen.findAllByText(/^(Loading|Checking)/)).length).toBeGreaterThan(0)
  })
  it('shows an error with a way to retry', async () => {
    const calls = serve({ 'GET ': new Fail(500, 'internal', 'database trouble') })
    open(path)
    expect((await screen.findAllByRole('alert'))[0]).toHaveTextContent('database trouble')
    await waitFor(() => expect(calls.some((c) => c.path.startsWith(api))).toBe(true))
    await waitFor(() => expect(screen.queryByText(/^(Loading|Checking)/)).toBeNull())
    const before = calls.filter((c) => c.path.startsWith(api)).length
    for (const b of screen.getAllByRole('button', { name: 'Try again' })) await userEvent.click(b)
    await waitFor(() =>
      expect(calls.filter((c) => c.path.startsWith(api)).length).toBeGreaterThan(before),
    )
  })
})

describe('empty states', () => {
  it.each([
    ['/assessments', 'Nothing has been assessed yet.'],
    ['/packages', 'No package has been inspected yet.'],
    ['/findings', 'No findings are recorded.'],
    ['/snapshots', 'No snapshots yet.'],
    ['/changes', 'A comparison needs two snapshots.'],
    ['/reports', 'There is nothing to report yet.'],
  ])('%s', async (path, text) => {
    serve({
      'GET assessments': { assessments: null, next: 0 },
      'GET findings': { findings: null, next: 0 },
      'GET snapshots': { snapshots: null, next: 0 },
    })
    open(path)
    expect(await screen.findByText(text)).toBeInTheDocument()
  })
  it('overview explains the workflow', async () => {
    const empty: Overview = {
      ...overview,
      database: { ...overview.database, assessments: 0, snapshots: 0 },
    }
    serve({ 'GET overview': empty })
    open('/')
    expect(await screen.findByText(/Instra never does/)).toBeInTheDocument()
  })
})

describe('overview', () => {
  it('shows recorded numbers only', async () => {
    serve({ 'GET overview': overview })
    open('/')
    expect(await screen.findByRole('link', { name: 'install.sh' })).toHaveAttribute(
      'href',
      '/assessments/assessment-001',
    )
    expect(screen.getByRole('img', { name: /Assessments per day/ })).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Findings by category' })).toHaveTextContent(
      'Privileged operations2',
    )
  })
})

describe('inspect', () => {
  const file = new File(['true'], 'install me.sh')
  const job = { id: 'j', kind: 'inspection', label: 'x', state: 'running', done: 0, started_at: '' }

  it('uploads, follows the job and opens the result', async () => {
    let polls = 0
    const calls = serve({
      'POST inspections': job,
      'GET jobs/j': () =>
        ++polls < 2 ? job : { ...job, state: 'succeeded', result: { id: 'assessment-001' } },
      'GET assessments/assessment-001/evidence': evidencePage,
      'GET assessments/assessment-001': reply,
    })
    open('/inspect')
    await userEvent.upload(await screen.findByLabelText(/Choose a shell script/), file)
    await userEvent.click(screen.getByRole('button', { name: 'Inspect without running' }))
    expect(await screen.findByRole('progressbar')).toBeInTheDocument()
    expect(
      await screen.findByRole('heading', { name: 'install.sh', level: 1 }, { timeout: 3000 }),
    ).toBeInTheDocument()
    const sent = calls.find((c) => c.method === 'POST')
    expect(sent?.path).toMatch(/^inspections\?name=install%20me\.sh&job=[\w-]{36}$/)
    expect(sent?.body).toBeInstanceOf(File)
  })

  it('cancels', async () => {
    let cancelled = false
    const calls = serve({
      'POST inspections': job,
      'GET jobs/j': () => ({ ...job, state: cancelled ? 'cancelled' : 'running' }),
      'DELETE jobs/j': () => {
        cancelled = true
        return undefined
      },
    })
    open('/inspect')
    await userEvent.upload(await screen.findByLabelText(/Choose a shell script/), file)
    await userEvent.click(screen.getByRole('button', { name: 'Inspect without running' }))
    await waitFor(() => expect(calls.some((c) => c.path === 'jobs/j')).toBe(true))
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(await screen.findByText('Cancelled. Nothing was stored.')).toBeInTheDocument()
  })

  it('shows why a file cannot be inspected', async () => {
    serve({
      'POST inspections': job,
      'GET jobs/j': {
        ...job,
        state: 'failed',
        error: { code: 'cannot_inspect', message: 'malformed package' },
      },
    })
    open('/inspect')
    await userEvent.upload(await screen.findByLabelText(/Choose a shell script/), file)
    await userEvent.click(screen.getByRole('button', { name: 'Inspect without running' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('malformed package')
  })

  it.each([
    [512, 'larger than the limit of 512 MiB. To raise it, set max_package_mib'],
    [4096, 'takes files up to 1.0 GiB. Use "instra inspect" in a terminal'],
  ])('refuses a file over the limit of %i MiB before sending it', async (mib, message) => {
    const calls = serve({ 'GET settings': { config: { inspect: { max_package_mib: mib } } } })
    open('/inspect')
    const big = new File(['x'], 'big.deb')
    Object.defineProperty(big, 'size', { value: Math.min(mib, 1024) * 1024 * 1024 + 1 })
    await userEvent.upload(await screen.findByLabelText(/Choose a shell script/), big)
    expect(await screen.findByRole('alert')).toHaveTextContent(message)
    expect(screen.getByRole('button', { name: 'Inspect without running' })).toBeDisabled()
    expect(calls.some((c) => c.method === 'POST')).toBe(false)
  })

  it('refuses an empty file before sending it', async () => {
    const calls = serve({})
    open('/inspect')
    await userEvent.upload(
      await screen.findByLabelText(/Choose a shell script/),
      new File([], 'empty.sh'),
    )
    expect(screen.getByRole('button', { name: 'Inspect without running' })).toBeDisabled()
    expect(calls.filter((c) => c.method === 'POST')).toHaveLength(0)
  })
})

describe('assessment', () => {
  const routes = {
    'GET assessments/assessment-001/evidence': evidencePage,
    'GET assessments/assessment-001': reply,
  }

  it('separates what is only known at run time', async () => {
    serve(routes)
    open('/assessments/assessment-001')
    const region = await screen.findByRole('region', { name: 'Only known at run time' })
    expect(region).toHaveTextContent('Commands that are only known at run time')
    expect(screen.getByRole('region', { name: 'Findings' })).not.toHaveTextContent('run time')
  })

  it('goes from a finding to its evidence and renders hostile text inertly', async () => {
    serve(routes)
    const { container } = open('/assessments/assessment-001')
    await userEvent.click(await screen.findByText('Installer requests elevated privileges'))
    await userEvent.click(screen.getAllByRole('button', { name: 'ev-1' })[0] as HTMLElement)
    const panel = await screen.findByRole('complementary', { name: 'Selected evidence' })
    await waitFor(() => expect(panel).toHaveFocus())
    expect(panel).toHaveTextContent('install.sh:7')
    expect(panel).toHaveTextContent('<img src=x onerror=alert(1)>')
    expect(container.querySelector('img[src="x"]')).toBeNull()
    expect(location.search).toBe('?evidence=ev-1')
  })

  it('filters evidence on the server', async () => {
    const calls = serve(routes)
    open('/assessments/assessment-001')
    await userEvent.type(await screen.findByLabelText(/Search subject/), 'etc')
    await userEvent.selectOptions(screen.getByLabelText('Class'), 'PREDICTED')
    await waitFor(() =>
      expect(calls.at(-1)?.path).toBe(
        'assessments/assessment-001/evidence?class=PREDICTED&q=etc&limit=100&cursor=',
      ),
    )
  })

  it('deletes only after confirmation, naming the item', async () => {
    const calls = serve({
      ...routes,
      'DELETE assessments/assessment-001': { deleted: [] },
      'GET assessments?': { assessments: null, next: 0 },
    })
    open('/assessments/assessment-001')
    await userEvent.click(await screen.findByRole('button', { name: 'Delete' }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog).toHaveTextContent('assessment-001')
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Delete assessment' }))
    await screen.findByRole('heading', { name: 'Assessments', level: 1 })
    expect(calls.find((c) => c.method === 'DELETE')?.body).toEqual({ confirm: 'assessment-001' })
  })
})

describe('findings', () => {
  it('loads more pages and links to evidence', async () => {
    serve({
      'GET findings': (c: Call) =>
        c.path.endsWith('cursor=5')
          ? { findings: [{ ...row, id: 'fd-9', title: 'Second page' }], next: 0 }
          : { findings: [row], next: 5 },
    })
    open('/findings')
    await userEvent.click(await screen.findByRole('button', { name: 'Show more' }))
    expect(await screen.findByText('Second page')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull()
    await userEvent.click(screen.getByText(row.title))
    expect(screen.getAllByRole('link', { name: 'ev-1' })[0]).toHaveAttribute(
      'href',
      '/assessments/assessment-001?evidence=ev-1',
    )
  })
})

describe('snapshots', () => {
  it('previews the scope and lists paths that will not be read', async () => {
    const calls = serve({
      'GET settings': {
        default_scope: { components: ['filesystem', 'config'], hash_targets: true },
      },
      'GET snapshots': { snapshots: snaps, next: 0 },
      'GET assessments': { assessments: [summary], next: 0 },
      'POST snapshots/scope': {
        scope: {
          components: ['filesystem'],
          roots: ['/etc'],
          targets_for: 'assessment-001',
          limits: {},
        },
        targets: [{ path: '/srv/x', status: 'not_authorized' }],
        target_counts: { accepted: 3, not_authorized: 1 },
      },
    })
    open('/snapshots?for=assessment-001')
    await screen.findByRole('option', { name: /install.sh/ })
    await waitFor(() => expect(screen.getByLabelText('Filesystem')).toBeChecked())
    await userEvent.click(await screen.findByRole('button', { name: 'Preview scope' }))
    expect(await screen.findByText('1 artifact path will not be read')).toBeInTheDocument()
    expect(screen.getByText('/srv/x')).toBeInTheDocument()
    expect(calls.at(-1)?.body).toMatchObject({
      for: 'assessment-001',
      components: ['filesystem', 'config'],
      hash_targets: true,
    })
  })

  it('shows missing data as unavailable, not as absent', async () => {
    serve({
      'GET snapshots/snapshot-002/items': {
        items: [{ key: '/etc/a', state: 'present', attrs: { mode: '0644' } }],
        next: '',
        total: 1,
      },
      'GET snapshots/snapshot-002': snapshot,
    })
    open('/snapshots/snapshot-002')
    const coverage = await screen.findByRole('region', { name: 'Coverage' })
    expect(coverage).toHaveTextContent('Unavailable')
    expect(coverage).toHaveTextContent('Nothing was read')
    expect(coverage).not.toHaveTextContent('0 items')
    expect(coverage).toHaveTextContent('/etc/private: denied')
    expect(await screen.findByText('/etc/a')).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'Services' })).toBeNull()
  })

  it('names the comparisons that a deletion would take along', async () => {
    const calls = serve({
      'GET snapshots/snapshot-002/items': { items: [], next: '', total: 0 },
      'GET snapshots/snapshot-002': snapshot,
      'GET snapshots?': { snapshots: null, next: 0 },
      'GET assessments': { assessments: null, next: 0 },
      'DELETE snapshots/snapshot-002': (c: Call) =>
        (c.body as { with_assessments: string[] }).with_assessments.includes('assessment-007')
          ? { deleted: [] }
          : new Fail(409, 'referenced', 'in use', ['assessment-007']),
    })
    open('/snapshots/snapshot-002')
    await userEvent.click(await screen.findByRole('button', { name: 'Delete' }))
    await userEvent.click(screen.getByRole('button', { name: 'Delete snapshot' }))
    expect(await screen.findByText('assessment-007')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Delete snapshot and comparisons' }))
    await screen.findByRole('heading', { name: 'Snapshots', level: 1 })
    expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(2)
  })
})

describe('changes', () => {
  it('compares the two newest snapshots by default and refuses equal ones', async () => {
    const calls = serve({
      'GET snapshots': { snapshots: snaps, next: 0 },
      'GET assessments': { assessments: [summary], next: 0 },
      'POST comparisons': new Fail(429, 'busy', 'Another comparison is still running.'),
    })
    open('/changes')
    const go = await screen.findByRole('button', { name: 'Compare' })
    await userEvent.click(go)
    expect(await screen.findByRole('alert')).toHaveTextContent('still running')
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({
      before: 'snapshot-001',
      after: 'snapshot-002',
    })
    await userEvent.selectOptions(screen.getByLabelText('Before'), 'snapshot-002')
    expect(go).toBeDisabled()
  })
})

describe('rules', () => {
  it('lists problems with line numbers', async () => {
    serve({
      'GET rules': { rules: [] },
      'POST rules/validate': {
        valid: false,
        count: 0,
        problems: [{ line: 3, rule: 'X-1', message: 'missing title' }],
      },
    })
    open('/rules')
    await userEvent.type(await screen.findByLabelText('Rule file (YAML)'), 'schema: 1')
    await userEvent.click(screen.getByRole('button', { name: 'Check rules' }))
    expect(await screen.findByText(/Line 3: X-1: missing title/)).toBeInTheDocument()
  })
})

describe('reports', () => {
  it('previews HTML in a frame without any permission', async () => {
    serve({
      'GET assessments': { assessments: [summary], next: 0 },
      'GET reports/assessment-001': { any: 'report' },
    })
    open('/reports?id=assessment-001')
    const frame = await screen.findByTitle('Report preview')
    expect(frame).toHaveAttribute('sandbox', '')
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined)
    await userEvent.click(screen.getByRole('button', { name: 'Download' }))
    expect(click).toHaveBeenCalledOnce()
  })
})

describe('settings', () => {
  it('shows what would be removed before removing it', async () => {
    const calls = serve({
      'GET settings': {
        version: { version: '1.0.0', commit: 'c', go: 'go', target: 'linux/amd64' },
        config: { ui: { address: '127.0.0.1:9877' } },
        database: overview.database,
        address: '127.0.0.1:9877',
        default_scope: { components: [], roots: ['/etc'], limits: {} },
      },
      'GET doctor': { ok: true, checks: [{ name: 'database', status: 'ok', detail: 'fine' }] },
      'POST assessments/prune': { deleted: ['assessment-001'] },
    })
    open('/settings')
    await userEvent.click(await screen.findByRole('button', { name: 'Find old assessments' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete 1 assessment?' })
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([
      { keep_last: 50, older_than_days: 90, dry_run: true, confirm: false },
    ])
    await userEvent.click(within(dialog).getByRole('button', { name: 'Delete them' }))
    expect(await screen.findByText('Removed 1 assessment.')).toBeInTheDocument()
    expect(calls.findLast((c) => c.method === 'POST')?.body).toMatchObject({
      confirm: true,
      ids: ['assessment-001'],
    })
  })
})

describe('background work', () => {
  const running = {
    id: 'j-1',
    kind: 'snapshot',
    label: 'nightly',
    state: 'running',
    done: 5,
    started_at: '',
  }
  const lists = {
    'GET settings': { default_scope: { components: ['filesystem'] } },
    'GET snapshots': { snapshots: [], next: 0 },
    'GET assessments': { assessments: [], next: 0 },
  }

  it('is found again after a page change and can be cancelled', async () => {
    let state = 'running'
    serve({
      ...lists,
      'GET jobs': { jobs: [{ ...running, kind: 'comparison', id: 'other' }, running] },
      'GET jobs/j-1': () => ({ ...running, state }),
      'DELETE jobs/j-1': () => {
        state = 'cancelled'
        return undefined
      },
    })
    open('/snapshots')
    expect(await screen.findByText('Creating snapshot nightly')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Create snapshot' })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(await screen.findByText('Cancelled. Nothing was stored.')).toBeInTheDocument()
  })

  it('survives a failed progress request', async () => {
    let n = 0
    serve({
      ...lists,
      'GET jobs': { jobs: [running] },
      'GET jobs/j-1': () => (++n === 1 ? new Fail(500, 'internal', 'hiccup') : running),
    })
    open('/snapshots')
    await waitFor(() => expect(n).toBeGreaterThan(1), { timeout: 3000 })
    expect(screen.getByRole('progressbar')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByText('hiccup')).toBeNull())
  })

  it('is cancelled by its ID when the answer has not arrived', async () => {
    const calls = serve({
      'GET jobs': { jobs: [] },
      'POST inspections': never,
      'DELETE jobs/': undefined,
      'GET jobs/': (c: Call) => ({
        ...running,
        id: c.path.slice(5),
        kind: 'inspection',
        state: 'succeeded',
        result: { id: 'assessment-001' },
      }),
      'GET assessments/assessment-001/evidence': evidencePage,
      'GET assessments/assessment-001': reply,
    })
    open('/inspect')
    await userEvent.upload(
      await screen.findByLabelText(/Choose a shell script/),
      new File(['x'], 'a.sh'),
    )
    await userEvent.click(screen.getByRole('button', { name: 'Inspect without running' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
    // It had already finished, so the result is shown instead of a false claim.
    expect(await screen.findByRole('heading', { name: 'install.sh', level: 1 })).toBeInTheDocument()
    const id = /job=([\w-]+)/.exec(calls.find((c) => c.method === 'POST')?.path ?? '')?.[1]
    expect(calls.find((c) => c.method === 'DELETE')?.path).toBe(`jobs/${id}`)
  })
})

describe('honest lists', () => {
  it('reports a failed artifact list', async () => {
    serve({
      'GET settings': { default_scope: { components: ['filesystem'] } },
      'GET snapshots': { snapshots: snaps, next: 0 },
      'GET assessments': new Fail(500, 'internal', 'artifacts broke'),
    })
    open('/snapshots')
    expect(await screen.findByText('artifacts broke')).toBeInTheDocument()
  })

  it('says when a sort covers only the loaded rows, and keeps focus at the end', async () => {
    const more = { ...summary, id: 'assessment-000', title: 'older.sh' }
    serve({
      'GET assessments': (c: Call) =>
        c.path.endsWith('cursor=1')
          ? { assessments: [more], next: 0 }
          : { assessments: [summary], next: 1 },
    })
    open('/assessments')
    await userEvent.click(await screen.findByRole('button', { name: 'Evidence' }))
    expect(screen.getByText(/covers the rows shown, not the whole list/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show more' }))
    await screen.findByText('older.sh')
    expect(screen.getByText('All rows are shown.')).toHaveFocus()
    expect(screen.queryByText(/covers the rows shown/)).toBeNull()
  })

  it('marks redacted names and scripts that were cut off', async () => {
    const file = { type: 'file', mode: '0644', size: 1, owner: 'root', group: 'root' }
    serve({
      'GET assessments/assessment-001/evidence': evidencePage,
      'GET assessments/assessment-001/files': {
        files: [
          { ...file, path: '/a/[redacted]', redacted: true },
          { ...file, path: '/a/[redacted]', redacted: true },
        ],
        next: 0,
        total: 2,
      },
      'GET assessments/assessment-001': {
        ...reply,
        file_count: 2,
        assessment: {
          ...reply.assessment,
          package: {
            name: 'p',
            version: '1',
            architecture: 'all',
            maintainer: 'm',
            description: 'd',
            unpacked_bytes: 2,
            dependencies: null,
            conffiles: null,
            scripts: [{ name: 'postinst', size: 1, dialect: 'sh', syntax: 'ok', truncated: true }],
          },
        },
      },
    })
    open('/assessments/assessment-001')
    expect(await screen.findAllByText('name redacted')).toHaveLength(2)
    expect(screen.getByRole('region', { name: 'Package' })).toHaveTextContent(
      'postinst: not fully analysed',
    )
  })

  it('does not deny a finding that is listed below', async () => {
    serve({
      'GET assessments/assessment-001/evidence': evidencePage,
      'GET assessments/assessment-001': {
        ...reply,
        assessment: {
          ...reply.assessment,
          findings: (reply.assessment.findings ?? []).filter(
            (f) => f.category === 'dynamic-behaviour',
          ),
        },
      },
    })
    open('/assessments/assessment-001')
    expect(await screen.findByText('No other rule matched.')).toBeVisible()
    expect(screen.queryByText('No rule matched.')).toBeNull()
  })

  it('shows how much of a script was understood', async () => {
    const show = (coverage: unknown) =>
      serve({
        'GET assessments/assessment-001/evidence': evidencePage,
        'GET assessments/assessment-001': {
          ...reply,
          assessment: {
            ...reply.assessment,
            script: { ...reply.assessment.script, coverage },
            package: {
              name: 'p',
              version: '1',
              architecture: 'all',
              maintainer: 'm',
              description: 'd',
              unpacked_bytes: 2,
              dependencies: null,
              conffiles: null,
              scripts: [{ name: 'postinst', size: 1, dialect: 'sh', syntax: 'ok', coverage }],
            },
          },
        },
      })
    show({ commands: 4, complete: false, reasons: ['1 command is only known at run time'] })
    const view = open('/assessments/assessment-001')
    expect(await screen.findByText('Only in part')).toBeVisible()
    expect(screen.getByRole('region', { name: 'Package' })).toHaveTextContent(
      'parsed, but 1 command is only known at run time',
    )
    view.unmount()
    show({ commands: 4, complete: true })
    const second = open('/assessments/assessment-001')
    expect(await screen.findByText('Yes, all 4 commands')).toBeVisible()
    second.unmount()
    show(undefined)
    open('/assessments/assessment-001')
    expect(await screen.findByText('Not recorded')).toBeVisible()
  })

  it('returns focus to where the evidence was opened', async () => {
    serve({
      'GET assessments/assessment-001/evidence': evidencePage,
      'GET assessments/assessment-001': reply,
    })
    open('/assessments/assessment-001')
    const subject = await screen.findByRole('button', { name: evidence.subject.value })
    await userEvent.click(subject)
    const panel = await screen.findByRole('complementary', { name: 'Selected evidence' })
    await waitFor(() => expect(panel).toHaveFocus())
    await userEvent.click(within(panel).getByRole('button', { name: 'Close' }))
    expect(subject).toHaveFocus()
  })

  it('asks again before another incompatible pair is compared', async () => {
    serve({
      'GET snapshots': { snapshots: snaps, next: 0 },
      'GET assessments': { assessments: [], next: 0 },
      'POST comparisons': new Fail(409, 'incompatible_snapshots', 'different computers'),
    })
    open('/changes')
    await userEvent.click(await screen.findByRole('button', { name: 'Compare' }))
    await userEvent.click(await screen.findByLabelText(/Compare anyway/))
    await userEvent.selectOptions(screen.getByLabelText('Before'), 'snapshot-002')
    expect(screen.getByLabelText(/Compare anyway/)).not.toBeChecked()
  })
})

describe('paging', () => {
  it('does not claim completeness after a failed page, and can try it again', async () => {
    let fail = true
    serve({
      'GET assessments': (c: Call) => {
        if (!c.path.endsWith('cursor=1')) return { assessments: [summary], next: 1 }
        if (fail) return new Fail(500, 'internal', 'page broke')
        return { assessments: [{ ...summary, id: 'assessment-000', title: 'older.sh' }], next: 0 }
      },
    })
    open('/assessments')
    await userEvent.click(await screen.findByRole('button', { name: 'Show more' }))
    expect(await screen.findByText('page broke')).toBeInTheDocument()
    expect(screen.queryByText('All rows are shown.')).toBeNull()
    fail = false
    await userEvent.click(screen.getByRole('button', { name: 'Show more' }))
    expect(await screen.findByText('older.sh')).toBeInTheDocument()
    expect(screen.getByText('install.sh')).toBeInTheDocument()
    expect(screen.queryByText('page broke')).toBeNull()
  })
})
