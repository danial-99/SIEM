import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { useData } from '../hooks'
import type { Action, BlockedIp } from '../types'
import { ActionDialog } from '../components/ActionDialog'
import { useSystem } from '../components/ResponseButtons'
import { useToast } from '../components/Toast'
import { ago, fmtDate } from '../format'

export function BlockedIpsPage() {
  const { can } = useAuth()
  const toast = useToast()
  const system = useSystem()
  const { data, error, reload } = useData(() => api.get<BlockedIp[]>('/api/blocked-ips'), [])
  const [ip, setIp] = useState('')
  const [pending, setPending] = useState<{ kind: 'block'; ip: string } | { kind: 'unblock'; entry: BlockedIp } | null>(null)
  const [showOld, setShowOld] = useState(false)
  const isAdmin = can('ADMIN')
  const rows = (data ?? []).filter(b => showOld || b.active)

  function submit(e: FormEvent) {
    e.preventDefault()
    if (ip.trim()) setPending({ kind: 'block', ip: ip.trim() })
  }

  async function run(reason: string) {
    if (!pending) return
    const a = pending.kind === 'block'
      ? await api.post<Action>('/api/blocked-ips', { ip: pending.ip, reason })
      : await api.post<Action>(`/api/blocked-ips/${pending.entry.id}/unblock`, { reason })
    toast(a.status === 'COMPLETED' ? 'ok' : 'error', a.resultMessage ?? a.status)
    if (pending.kind === 'block') setIp('')
    reload()
  }

  return (
    <div className="page">
      <header className="page-head"><h1>Blocked IPs</h1><span className="muted">Enforced on {system?.blockEnforcedOn ?? '…'}</span></header>

      <div className="grid-2">
        <form className="card stack" onSubmit={submit}>
          <h2>Block a new IP</h2>
          <div className="row">
            <input className="grow mono" placeholder="203.0.113.7" value={ip} onChange={e => setIp(e.target.value)}
                   disabled={!isAdmin} aria-label="IP address" />
            <button className="btn btn-warn" disabled={!isAdmin || !ip.trim()}>Block</button>
          </div>
          {!isAdmin && <p className="hint">Only ADMIN can block IPs.</p>}
        </form>
        <div className="card stack">
          <h2>Protected (never blocked)</h2>
          <p className="muted">SIEM, gateways, DNS and hypervisors. This list is <code>cg.response.protected-ips</code> in <code>application.yml</code>.</p>
          <div className="row wrap">{system?.protectedIps.map(p => <code key={p} className="tag">{p}</code>)}</div>
        </div>
      </div>

      {error && <p className="error">{error}</p>}
      <div className="card table-wrap">
        <div className="row between table-tools">
          <strong>{rows.length} entries</strong>
          <label className="row"><input type="checkbox" checked={showOld} onChange={e => setShowOld(e.target.checked)} /> Show removed</label>
        </div>
        <table className="table">
          <thead><tr><th>IP</th><th>Reason</th><th>By</th><th>When</th><th>Where</th><th>Status</th><th /></tr></thead>
          <tbody>
            {rows.map(b => (
              <tr key={b.id}>
                <td className="mono">{b.ip}</td>
                <td>{b.reason}</td>
                <td>{b.blockedBy}</td>
                <td title={fmtDate(b.createdAt)} className="nowrap">{ago(b.createdAt)}</td>
                <td>{b.enforcedOn}</td>
                <td>{b.active ? <span className="badge sev-high">Blocked</span> : <span className="badge" title={`${b.removedBy}, ${fmtDate(b.removedAt)}`}>Removed</span>}</td>
                <td>{b.active && isAdmin && <button className="btn btn-sm" onClick={() => setPending({ kind: 'unblock', entry: b })}>Unblock</button>}</td>
              </tr>
            ))}
            {data && rows.length === 0 && <tr><td colSpan={7} className="center muted">No IPs blocked</td></tr>}
          </tbody>
        </table>
      </div>

      {pending && (
        <ActionDialog
          mode={system?.responseMode ?? 'DEMO'}
          danger={pending.kind === 'block'}
          title={pending.kind === 'block' ? `IP block: ${pending.ip}` : `Unblock: ${pending.entry.ip}`}
          description={pending.kind === 'block'
            ? `Traffic from ${pending.ip} will be blocked on ${system?.blockEnforcedOn ?? 'the firewall'}.`
            : `The block on ${pending.entry.ip} will be removed and its traffic allowed again.`}
          confirmLabel={pending.kind === 'block' ? 'Block' : 'Unblock'}
          onConfirm={run}
          onClose={() => setPending(null)}
        />
      )}
    </div>
  )
}
