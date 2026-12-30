import { useState } from 'react'
import { api } from '../api'
import { useData } from '../hooks'
import type { AuditEntry, Page } from '../types'
import { fmtDate } from '../format'

export function AuditPage() {
  const { data, error } = useData(() => api.get<Page<AuditEntry>>('/api/audit?size=500'), [], 20000)
  const [onlyFailed, setOnlyFailed] = useState(false)
  const rows = (data?.items ?? []).filter(e => !onlyFailed || !e.success)
  return (
    <div className="page">
      <header className="page-head"><h1>Audit log</h1><span className="muted">Every login, change and action</span></header>
      {error && <p className="error">{error}</p>}
      <div className="card table-wrap">
        <div className="row between table-tools">
          <strong>{rows.length} entries (latest 500)</strong>
          <label className="row"><input type="checkbox" checked={onlyFailed} onChange={e => setOnlyFailed(e.target.checked)} /> Failures only</label>
        </div>
        <table className="table">
          <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Details</th><th>IP</th><th>Result</th></tr></thead>
          <tbody>
            {rows.map(e => (
              <tr key={e.id}>
                <td className="nowrap">{fmtDate(e.timestamp)}</td>
                <td>{e.username}</td>
                <td className="mono">{e.action}</td>
                <td className="details">{e.details ?? ''}</td>
                <td className="mono">{e.clientIp}</td>
                <td>{e.success ? <span className="ok-text">OK</span> : <span className="error">Failed</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
