import { FileUp } from 'lucide-react'
import { useId, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { ApiError } from '../api/client'
import { useJob, type JobControl } from '../api/hooks'
import { bytes, count, sentence } from '../format'
import { ErrorState } from './ui'

export function Progress({ control, what }: { control: JobControl; what: string }) {
  const { job, running, cancel } = control
  if (job?.state === 'cancelled') return <p role="status">Cancelled. Nothing was stored.</p>
  if (!running) return null
  return (
    <div className="sheet flex flex-wrap items-center justify-between gap-3 p-4">
      <div role="status" className="min-w-0">
        <p className="font-medium">{what}</p>
        <p className="hint">
          {job?.stage ? `${sentence(job.stage)}: ${count(job.done)} read` : 'Working'}
        </p>
      </div>
      <progress aria-label={what} className="h-2 grow accent-accent" />
      <button type="button" className="btn" onClick={cancel}>
        Cancel
      </button>
    </div>
  )
}

/** Sends one file to the local server, which inspects it without running it. */
export function Upload({ accept, noun, hint }: { accept?: string; noun: string; hint: string }) {
  const id = useId()
  const input = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File>()
  const [over, setOver] = useState(false)
  const go = useNavigate()
  const work = useJob('inspection', (j) => void go(`/assessments/${j.result?.['id']}`))
  const empty = file?.size === 0
  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (file && !empty) work.start(`inspections?name=${encodeURIComponent(file.name)}`, file)
      }}
    >
      <div
        className={`sheet border-2 border-dashed p-6 ${over ? 'border-accent bg-sunk' : ''}`}
        onDragOver={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          setFile(e.dataTransfer.files[0])
        }}
      >
        <label htmlFor={id} className="flex items-center gap-2 font-medium">
          <FileUp size={18} aria-hidden />
          Choose {noun} or drop it here
        </label>
        <p className="hint mt-1">{hint}</p>
        <input
          ref={input}
          id={id}
          type="file"
          accept={accept}
          disabled={work.running}
          className="mt-3 block w-full text-sm file:mr-3 file:min-h-9 file:cursor-pointer file:rounded file:border file:border-solid file:border-strong-line file:bg-surface file:px-3 file:text-ink"
          onChange={(e) => setFile(e.target.files?.[0])}
        />
        {file && (
          <p className="mt-3 text-sm">
            <span className="mono">{file.name}</span>, {bytes(file.size)}
          </p>
        )}
      </div>
      {empty && <ErrorState error={new ApiError(0, 'empty', 'This file is empty.')} />}
      <button type="submit" className="btn btn-primary" disabled={!file || empty || work.running}>
        Inspect without running
      </button>
      <Progress
        control={work}
        what={`Inspecting ${(work.job?.label || file?.name) ?? 'the file'}`}
      />
      {work.error && <ErrorState error={work.error} />}
    </form>
  )
}
