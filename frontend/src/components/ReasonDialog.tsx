import { useState, type FormEvent, type ReactNode } from 'react'
import { Modal } from './Modal'

/** Asks for a written reason (and optionally a typed confirmation) before a security-relevant change. */
export function ReasonDialog({ title, children, confirmLabel, danger, confirmText, onConfirm, onClose }: {
  title: string
  children?: ReactNode
  confirmLabel: string
  danger?: boolean
  /** When set, the user must type this exactly (case-insensitive) to enable the button. */
  confirmText?: string
  onConfirm: (reason: string, typed: string) => Promise<void>
  onClose: () => void
}) {
  const [reason, setReason] = useState('')
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const ok = reason.trim().length >= 5 && (!confirmText || typed.trim().toLowerCase() === confirmText.toLowerCase())

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setErr(null)
    try {
      await onConfirm(reason.trim(), typed.trim())
      onClose()
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title={title} onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        {children}
        <label className="field"><span>Reason (goes to the audit log)</span>
          <textarea rows={2} value={reason} onChange={e => setReason(e.target.value)} maxLength={300} required autoFocus />
        </label>
        {confirmText && (
          <label className="field"><span>Type <strong>{confirmText}</strong> to confirm</span>
            <input value={typed} onChange={e => setTyped(e.target.value)} autoComplete="off" />
          </label>
        )}
        {err && <p className="error">{err}</p>}
        <div className="row end">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} disabled={!ok || busy}>{busy ? 'Working…' : confirmLabel}</button>
        </div>
      </form>
    </Modal>
  )
}
