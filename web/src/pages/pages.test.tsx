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
    expect(calls[0]?.path).toBe('inspections?name=install%20me.sh')
    expect(calls[0]?.body).toBeInstanceOf(File)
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

  it('refuses an empty file before sending it', async () => {
    const calls = serve({})
    open('/inspect')
    await userEvent.upload(
      await screen.findByLabelText(/Choose a shell script/),
      new File([], 'empty.sh'),
    )
    expect(screen.getByRole('button', { name: 'Inspect without running' })).toBeDisabled()
    expect(calls).toHaveLength(0)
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
        (c.body as { with_assessments: boolean }).with_assessments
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
  })
})
