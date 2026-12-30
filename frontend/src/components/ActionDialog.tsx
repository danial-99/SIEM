import { useState, type FormEvent } from 'react'
import { Modal } from './Modal'

/**
 * Confirmation for disruptive actions. A written reason is required, and it lands in the audit log.
 */
export function ActionDialog(props: {
  title: string
  description: string
  confirmLabel: string
  danger?: boolean
  mode: 'DEMO' | 'LIVE'
  onConfirm: (reason: string) => Promise<void>
  onClose: () => void
}) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await props.onConfirm(reason.trim())
      props.onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title={props.title} onClose={props.onClose}>
      <form onSubmit={submit} className="stack">
        <p>{props.description}</p>
        {props.mode === 'DEMO'
          ? <p className="hint">Demo mode: this action is only simulated. Nothing is sent to a real device.</p>
          : <p className="warn-box">LIVE mode: this action runs on the real device or firewall.</p>}
        <label className="field">
          <span>Reason (saved in the audit log)</span>
          <textarea value={reason} onChange={e => setReason(e.target.value)} rows={3} required minLength={5}
                    maxLength={300} placeholder="For example: Alert #123, Mimikatz activity" autoFocus />
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row end">
          <button type="button" className="btn" onClick={props.onClose}>Cancel</button>
          <button type="submit" className={`btn ${props.danger ? 'btn-danger' : 'btn-primary'}`}
                  disabled={busy || reason.trim().length < 5}>
            {busy ? 'Working…' : props.confirmLabel}
          </button>
        </div>
      </form>
    </Modal>
  )
}
