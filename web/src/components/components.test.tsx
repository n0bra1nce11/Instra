import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { ApiError } from '../api/client'
import { DataTable } from './DataTable'
import {
  Availability,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  EvidenceBadge,
  LevelBadge,
  LoadingState,
} from './ui'

describe('badges', () => {
  it('always carry a text label', () => {
    render(
      <>
        {(['DECLARED', 'PREDICTED', 'OBSERVED', 'CORRELATED', 'UNKNOWN'] as const).map((c) => (
          <EvidenceBadge key={c} value={c} />
        ))}
        {(['info', 'review', 'issue'] as const).map((l) => (
          <LevelBadge key={l} value={l} />
        ))}
        {(['complete', 'partial', 'unavailable', 'skipped'] as const).map((s) => (
          <Availability key={s} value={s} />
        ))}
      </>,
    )
    for (const t of [
      'DECLARED',
      'PREDICTED',
      'OBSERVED',
      'CORRELATED',
      'UNKNOWN',
      'Info',
      'Review',
      'Issue',
      'Complete',
      'Partial',
      'Unavailable',
      'Skipped',
    ])
      expect(screen.getByText(t)).toBeInTheDocument()
  })
})

describe('states', () => {
  it('announce loading and errors, and can retry', async () => {
    const retry = vi.fn()
    render(
      <>
        <LoadingState what="Loading files" />
        <EmptyState title="Nothing here" />
        <ErrorState error={new ApiError(500, 'internal', 'It broke')} retry={retry} />
      </>,
    )
    expect(screen.getByRole('status')).toHaveTextContent('Loading files')
    expect(screen.getByRole('alert')).toHaveTextContent('It broke')
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(retry).toHaveBeenCalledOnce()
  })
})

describe('DataTable', () => {
  it('sorts by number and text with the keyboard', async () => {
    const rows = [
      { n: 10, t: 'b' },
      { n: 9, t: 'a' },
      { n: 100, t: 'c' },
    ]
    render(
      <DataTable
        caption="Numbers"
        rows={rows}
        id={(r) => r.t}
        columns={[
          { key: 'n', title: 'N', render: (r) => r.n, sort: (r) => r.n },
          { key: 't', title: 'T', render: (r) => r.t },
        ]}
      />,
    )
    const first = () =>
      within(screen.getByRole('table'))
        .getAllByRole('row')
        .slice(1)
        .map((r) => within(r).getAllByRole('cell')[0]?.textContent)
    expect(first()).toEqual(['10', '9', '100'])
    screen.getByRole('button', { name: 'N' }).focus()
    await userEvent.keyboard('{Enter}')
    expect(first()).toEqual(['9', '10', '100'])
    expect(screen.getByRole('columnheader', { name: 'N' })).toHaveAttribute(
      'aria-sort',
      'ascending',
    )
    await userEvent.keyboard('{Enter}')
    expect(first()).toEqual(['100', '10', '9'])
    expect(screen.queryByRole('button', { name: 'T' })).toBeNull()
  })
})

describe('ConfirmDialog', () => {
  it('focuses the harmless choice and needs a click to confirm', async () => {
    const confirm = vi.fn()
    function Harness() {
      const [open, setOpen] = useState(false)
      return (
        <>
          <button onClick={() => setOpen(true)}>Delete</button>
          <ConfirmDialog
            open={open}
            title="Delete it?"
            confirm="Delete now"
            onConfirm={confirm}
            onClose={() => setOpen(false)}
          >
            gone
          </ConfirmDialog>
        </>
      )
    }
    render(<Harness />)
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }))
    expect(screen.getByRole('dialog', { name: 'Delete it?' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Keep it' })).toHaveFocus()
    await userEvent.keyboard('{Enter}')
    expect(confirm).not.toHaveBeenCalled()
    expect(screen.queryByRole('dialog')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }))
    await userEvent.click(screen.getByRole('button', { name: 'Delete now' }))
    expect(confirm).toHaveBeenCalledOnce()
  })

  it('stays open when reopened before the late close event of the last time', async () => {
    function Harness() {
      const [open, setOpen] = useState(false)
      return (
        <>
          <button onClick={() => setOpen(true)}>Delete</button>
          <ConfirmDialog
            open={open}
            title="Delete it?"
            confirm="Delete now"
            onConfirm={vi.fn()}
            onClose={() => setOpen(false)}
          >
            gone
          </ConfirmDialog>
        </>
      )
    }
    render(<Harness />)
    const button = screen.getByRole('button', { name: 'Delete' })
    await userEvent.click(button)
    const dialog = screen.getByRole('dialog')
    fireEvent(dialog, new Event('cancel', { cancelable: true }))
    expect(screen.queryByRole('dialog')).toBeNull()
    await userEvent.click(button)
    fireEvent(dialog, new Event('close'))
    expect(screen.getByRole('dialog', { name: 'Delete it?' })).toBeInTheDocument()
  })
})
