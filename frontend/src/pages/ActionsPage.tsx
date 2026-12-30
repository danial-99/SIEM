import { api } from '../api'
import { useData } from '../hooks'
import type { Action, Page } from '../types'
import { ago, fmtDate, label } from '../format'

export function ActionsPage() {
  const { data, error } = useData(() => api.get<Page<Action>>('/api/actions?size=200'), [], 20000)
  return (
    <div className="page">
      <header className="page-head"><h1>Response actions</h1><span className="muted">History of Isolate, Block IP and Scan</span></header>
      {error && <p className="error">{error}</p>}
      <div className="card table-wrap">
        <table className="table">
          <thead><tr><th>When</th><th>Action</th><th>Target</th><th>By</th><th>Reason</th><th>Mode</th><th>Result</th></tr></thead>
          <tbody>
            {data?.items.map(a => (
              <tr key={a.id}>
                <td className="nowrap" title={fmtDate(a.createdAt)}>{ago(a.createdAt)}</td>
                <td><span className={`badge act-${a.type.toLowerCase()}`}>{label(a.type)}</span></td>
                <td className="mono">{a.target}</td>
                <td>{a.requestedBy}</td>
                <td>{a.reason}{a.alertId && <small className="muted"> (alert #{a.alertId})</small>}</td>
                <td><span className={`badge ${a.mode === 'LIVE' ? 'sev-critical' : ''}`}>{a.mode}</span></td>
                <td><span className={a.status === 'COMPLETED' ? 'ok-text' : 'error'}>{label(a.status)}</span><br /><small className="muted">{a.resultMessage}</small></td>
              </tr>
            ))}
            {data && data.items.length === 0 && <tr><td colSpan={7} className="center muted">No actions taken yet</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}
