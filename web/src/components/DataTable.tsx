import { ArrowDown, ArrowUp, ChevronsUpDown } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'

export interface Column<R> {
  key: string
  title: string
  render: (row: R) => ReactNode
  /** Makes the column sortable. */
  sort?: (row: R) => string | number
  className?: string
}

interface Props<R> {
  caption: string
  columns: Column<R>[]
  rows: R[]
  id: (row: R, position: number) => string
  rowClass?: (row: R) => string
  selected?: string | undefined
  /** More rows exist than are loaded. */
  partial?: boolean
}

/** A table that scrolls inside its own box, so the page never scrolls sideways. */
export function DataTable<R>({
  caption,
  columns,
  rows,
  id,
  rowClass,
  selected,
  partial,
}: Props<R>) {
  const [order, setOrder] = useState<{ key: string; down: boolean }>()
  const sorted = useMemo(() => {
    const by = columns.find((c) => c.key === order?.key)?.sort
    if (!by || !order) return rows
    const sign = order.down ? -1 : 1
    return [...rows].sort((a, b) => {
      const x = by(a)
      const y = by(b)
      return (
        sign *
        (typeof x === 'number' && typeof y === 'number'
          ? x - y
          : String(x).localeCompare(String(y)))
      )
    })
  }, [rows, columns, order])
  return (
    <>
      {partial && order && (
        <p className="hint" role="status">
          Sorted by {columns.find((c) => c.key === order.key)?.title}. This covers the rows shown,
          not the whole list.
        </p>
      )}
      <div
        className="sheet overflow-x-auto"
        tabIndex={0}
        role="region"
        aria-label={`${caption} table`}
      >
        <table className="w-full border-collapse text-sm">
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr className="border-b border-strong-line text-left">
              {columns.map((c) => {
                const on = order?.key === c.key
                const Icon = !on ? ChevronsUpDown : order.down ? ArrowDown : ArrowUp
                return (
                  <th
                    key={c.key}
                    scope="col"
                    className="px-3 py-2 font-semibold whitespace-nowrap"
                    aria-sort={
                      c.sort ? (on ? (order.down ? 'descending' : 'ascending') : 'none') : undefined
                    }
                  >
                    {c.sort ? (
                      <button
                        type="button"
                        className="inline-flex items-center gap-1"
                        onClick={() => setOrder({ key: c.key, down: on && !order.down })}
                      >
                        {c.title}
                        <Icon size={13} aria-hidden />
                      </button>
                    ) : (
                      c.title
                    )}
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {sorted.map((r, at) => (
              <tr
                key={id(r, at)}
                aria-current={selected === id(r, at) || undefined}
                className={`border-b border-line align-top last:border-0 ${selected === id(r, at) ? 'bg-sunk' : ''}`}
              >
                {columns.map((c, n) => (
                  <td
                    key={c.key}
                    className={`px-3 py-2 ${c.className ?? ''} ${n === 0 ? (rowClass?.(r) ?? '') : ''}`}
                  >
                    {c.render(r)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}
