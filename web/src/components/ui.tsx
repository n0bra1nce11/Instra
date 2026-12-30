import {
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleHelp,
  CircleX,
  Eye,
  FileText,
  Info,
  Link2,
  LoaderCircle,
  Telescope,
  TriangleAlert,
} from 'lucide-react'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import type { ApiError } from '../api/client'
import type { EvidenceClass, Level, Status } from '../api/types'
import { count, sentence, words } from '../format'

const classes: Record<EvidenceClass, { icon: typeof Eye; color: string; meaning: string }> = {
  DECLARED: {
    icon: FileText,
    color: 'text-declared',
    meaning: 'The package states this about itself.',
  },
  PREDICTED: {
    icon: Telescope,
    color: 'text-predicted',
    meaning: 'Derived from source text that was not run.',
  },
  OBSERVED: { icon: Eye, color: 'text-observed', meaning: 'A difference between two snapshots.' },
  CORRELATED: {
    icon: Link2,
    color: 'text-correlated',
    meaning: 'A relationship between other evidence. It does not prove a cause.',
  },
  UNKNOWN: { icon: CircleHelp, color: 'text-unknown', meaning: 'Could not be determined.' },
}
export const classMeaning = (c: EvidenceClass) => classes[c].meaning

export function EvidenceBadge({ value }: { value: EvidenceClass }) {
  const { icon: Icon, color } = classes[value]
  return (
    <span className={`inline-flex items-center gap-1 text-xs font-semibold tracking-wide ${color}`}>
      <Icon size={14} aria-hidden />
      {value}
    </span>
  )
}

const levels: Record<Level, { icon: typeof Eye; color: string; label: string }> = {
  info: { icon: Info, color: 'text-info', label: 'Info' },
  review: { icon: TriangleAlert, color: 'text-review', label: 'Review' },
  issue: { icon: CircleAlert, color: 'text-issue', label: 'Issue' },
}

export function LevelBadge({ value, n }: { value: Level; n?: number }) {
  const { icon: Icon, color, label } = levels[value]
  return (
    <span
      className={`inline-flex items-center gap-1 text-sm font-medium whitespace-nowrap ${color}`}
    >
      <Icon size={15} aria-hidden />
      {n === undefined ? label : `${count(n)} ${label.toLowerCase()}`}
    </span>
  )
}

export function Levels({ counts }: { counts: Record<string, number> | null | undefined }) {
  const shown = (['issue', 'review', 'info'] as const).filter((l) => counts?.[l])
  if (shown.length === 0) return <span className="text-muted">No findings</span>
  return (
    <span className="inline-flex flex-wrap gap-x-3">
      {shown.map((l) => (
        <LevelBadge key={l} value={l} n={counts?.[l] ?? 0} />
      ))}
    </span>
  )
}

const statuses: Record<Status, { icon: typeof Eye; color: string }> = {
  complete: { icon: CircleCheck, color: 'text-observed' },
  partial: { icon: CircleDashed, color: 'text-review' },
  unavailable: { icon: CircleX, color: 'text-issue' },
  skipped: { icon: CircleDashed, color: 'text-muted' },
}

export function Availability({ value }: { value: Status }) {
  const { icon: Icon, color } = statuses[value]
  return (
    <span className={`inline-flex items-center gap-1 text-sm whitespace-nowrap ${color}`}>
      <Icon size={15} aria-hidden />
      {sentence(value)}
    </span>
  )
}

export function Page({
  title,
  intro,
  actions,
  children,
}: {
  title: string
  intro?: ReactNode
  actions?: ReactNode
  children: ReactNode
}) {
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    document.title = `${title} · Instra`
    heading.current?.focus({ preventScroll: true })
  }, [title])
  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 max-w-3xl">
          <h1 ref={heading} tabIndex={-1} className="break-words outline-none">
            {title}
          </h1>
          {intro && <div className="mt-1 text-muted">{intro}</div>}
        </div>
        {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
      </header>
      {children}
    </div>
  )
}

export function Section({
  title,
  hint,
  actions,
  children,
}: {
  title: string
  hint?: ReactNode
  actions?: ReactNode
  children: ReactNode
}) {
  const id = useId()
  return (
    <section aria-labelledby={id} className="space-y-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id={id}>{title}</h2>
          {hint && <p className="hint">{hint}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  )
}

export function LoadingState({ what = 'Loading' }: { what?: string }) {
  return (
    <p role="status" className="sheet flex items-center gap-2 p-4 text-muted">
      <LoaderCircle size={16} className="animate-spin" aria-hidden />
      {what}…
    </p>
  )
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="sheet border-dashed p-6">
      <p className="font-medium">{title}</p>
      {children && <div className="mt-1 text-muted">{children}</div>}
    </div>
  )
}

export function ErrorState({ error, retry }: { error: ApiError; retry?: () => void }) {
  return (
    <div role="alert" className="sheet border-l-4 border-l-issue p-4">
      <p className="flex items-center gap-2 font-medium">
        <CircleX size={16} className="text-issue" aria-hidden />
        This did not work
      </p>
      <p className="mt-1 break-words">{error.message}</p>
      {retry && (
        <button type="button" className="btn mt-3" onClick={retry}>
          Try again
        </button>
      )}
    </div>
  )
}

export function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="edge-UNKNOWN sheet p-4">
      <p className="font-medium">{title}</p>
      <div className="mt-1 text-sm text-muted">{children}</div>
    </div>
  )
}

export function Fields({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_minmax(0,1fr)] gap-x-6 gap-y-1.5 text-sm">
      {rows
        .filter(([, v]) => v !== undefined && v !== null && v !== '')
        .map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted">{k}</dt>
            <dd className="min-w-0 break-words">{v}</dd>
          </div>
        ))}
    </dl>
  )
}

export function Tallies({
  counts,
  label,
}: {
  counts: Record<string, number> | undefined
  label: string
}) {
  const rows = Object.entries(counts ?? {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  if (rows.length === 0) return <p className="text-muted">None recorded.</p>
  return (
    <ul aria-label={label} className="flex flex-wrap gap-2">
      {rows.map(([k, n]) => (
        <li key={k} className="rounded border border-line bg-surface px-2.5 py-1 text-sm">
          <span className="font-semibold tabular-nums">{count(n)}</span> {words(k)}
        </li>
      ))}
    </ul>
  )
}

export function Dialog({
  title,
  open,
  onClose,
  children,
}: {
  title: string
  open: boolean
  onClose: () => void
  children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) d.showModal() // also traps focus and returns it afterwards
    if (!open && d.open) d.close()
  }, [open])
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault() // the open property decides, so that both always agree
        onClose()
      }}
      onClose={() => {
        // This event is late. It must not undo a dialog that is open again.
        if (!ref.current?.open) onClose()
      }}
      className="m-auto w-[min(34rem,calc(100vw-2rem))] rounded border border-strong-line bg-surface p-5 text-ink backdrop:bg-black/50"
    >
      {open && (
        <>
          <h2 id={id} className="text-lg">
            {title}
          </h2>
          {children}
        </>
      )}
    </dialog>
  )
}

export function ConfirmDialog(props: {
  open: boolean
  title: string
  confirm: string
  busy?: boolean
  error?: ApiError | undefined
  onConfirm: () => void
  onClose: () => void
  children: ReactNode
}) {
  return (
    <Dialog open={props.open} title={props.title} onClose={props.onClose}>
      <div className="mt-2 space-y-3">{props.children}</div>
      {props.error && (
        <p role="alert" className="mt-3 text-issue">
          {props.error.message}
        </p>
      )}
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <button type="button" className="btn" autoFocus onClick={props.onClose}>
          Keep it
        </button>
        <button
          type="button"
          className="btn btn-danger"
          disabled={props.busy}
          onClick={props.onConfirm}
        >
          {props.confirm}
        </button>
      </div>
    </Dialog>
  )
}

export function Search({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string
  value: string
  onChange: (v: string) => void
  placeholder?: string
}) {
  const id = useId()
  return (
    <div className="min-w-48 grow">
      <label className="label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        type="search"
        className="field"
        value={value}
        placeholder={placeholder}
        maxLength={200}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  )
}

export function Select({
  label,
  value,
  onChange,
  options,
  disabled,
}: {
  label: string
  value: string
  onChange: (v: string) => void
  options: [string, string][]
  disabled?: boolean
}) {
  const id = useId()
  return (
    <div className="min-w-40">
      <label className="label" htmlFor={id}>
        {label}
      </label>
      <select
        id={id}
        className="field"
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value)}
      >
        {options.map(([v, text]) => (
          <option key={v} value={v}>
            {text}
          </option>
        ))}
      </select>
    </div>
  )
}

export function More({ more }: { more: (() => void) | undefined }) {
  const [used, setUsed] = useState(false)
  const end = useRef<HTMLParagraphElement>(null)
  const finished = used && !more
  useEffect(() => {
    if (finished) end.current?.focus() // the button that had it is gone
  }, [finished])
  if (more)
    return (
      <button
        type="button"
        className="btn"
        onClick={() => {
          setUsed(true)
          more()
        }}
      >
        Show more
      </button>
    )
  return finished ? (
    <p ref={end} tabIndex={-1} className="hint outline-none">
      All rows are shown.
    </p>
  ) : null
}
