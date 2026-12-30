import { Link } from 'react-router-dom'
import { api } from '../api'
import { useData } from '../hooks'
import { SEVERITIES, type DashboardSummary, type NamedCount, type Severity, type WazuhStatus } from '../types'
import { SeverityBadge } from '../components/Badges'
import { ago, label } from '../format'

const SEV_VAR: Record<Severity, string> = {
  CRITICAL: 'var(--sev-critical)', HIGH: 'var(--sev-high)', MEDIUM: 'var(--sev-medium)', LOW: 'var(--sev-low)',
}

export function DashboardPage() {
  const { data: d, error } = useData(() => api.get<DashboardSummary>('/api/dashboard'), [], 15000)

  if (error && !d) return <p className="error">{error}</p>
  if (!d) return <p className="muted">Loading…</p>

  const maxDay = Math.max(1, ...d.last7Days.map(x => SEVERITIES.reduce((s, k) => s + (x.counts[k] ?? 0), 0)))

  return (
    <div className="page">
      <header className="page-head">
        <h1>Dashboard</h1>
        <span className="muted">Updates every 15 seconds</span>
      </header>

      <WazuhCard />

      <section className="kpis">
        {SEVERITIES.map(s => (
          <Link key={s} to={`/alerts?severity=${s}&status=NEW&status=ACKNOWLEDGED`} className={`kpi kpi-${s.toLowerCase()}`}>
            <span className="kpi-label">Open {label(s)}</span>
            <span className="kpi-value">{d.openBySeverity[s] ?? 0}</span>
          </Link>
        ))}
        <Link to="/devices" className="kpi">
          <span className="kpi-label">Devices online</span>
          <span className="kpi-value">{d.devicesActive}<small> / {d.devicesTotal}</small></span>
          <span className="kpi-sub">{d.devicesDisconnected} offline · {d.devicesIsolated} isolated</span>
        </Link>
        <div className="kpi">
          <span className="kpi-label">Alerts (24 h)</span>
          <span className="kpi-value">{d.alertsLast24h}</span>
          <span className="kpi-sub">{d.blockedIps} IPs blocked</span>
        </div>
      </section>

      <section className="grid-2">
        <div className="card">
          <h2>Last 7 days</h2>
          <div className="bars" role="img" aria-label="Alerts per day by severity">
            {d.last7Days.map(day => {
              const total = SEVERITIES.reduce((s, k) => s + (day.counts[k] ?? 0), 0)
              return (
                <div key={day.day} className="bar-col" title={`${day.day}: ${total} alerts`}>
                  <span className="bar-total">{total}</span>
                  <div className="bar-stack" style={{ height: `${(total / maxDay) * 100}%` }}>
                    {SEVERITIES.map(s => (day.counts[s] ?? 0) > 0 && (
                      <div key={s} style={{ flexGrow: day.counts[s], background: SEV_VAR[s] }}
                           title={`${label(s)}: ${day.counts[s]}`} />
                    ))}
                  </div>
                  <span className="bar-label">{new Date(day.day).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric' })}</span>
                </div>
              )
            })}
          </div>
          <div className="legend">
            {SEVERITIES.map(s => <span key={s}><i style={{ background: SEV_VAR[s] }} />{label(s)}</span>)}
          </div>
        </div>

        <div className="card">
          <h2>Needs attention: open Critical and High</h2>
          {d.recentCritical.length === 0 ? <p className="muted">No open critical or high alerts.</p> : (
            <ul className="list">
              {d.recentCritical.map(a => (
                <li key={a.id}>
                  <Link to={`/alerts?open=${a.id}`} className="list-row">
                    <SeverityBadge severity={a.severity} />
                    <span className="grow ellipsis">{a.title}</span>
                    <span className="muted nowrap">{a.device?.hostname} · {ago(a.timestamp)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      <section className="grid-3">
        <RankCard title="By source (7 days)" rows={d.bySource} />
        <RankCard title="Devices with the most alerts" rows={d.topDevices} />
        <RankCard title="MITRE ATT&CK tactics" rows={d.topTactics} />
      </section>
    </div>
  )
}

function RankCard({ title, rows }: { title: string; rows: NamedCount[] }) {
  const max = Math.max(1, ...rows.map(r => r.count))
  return (
    <div className="card">
      <h2>{title}</h2>
      {rows.length === 0 ? <p className="muted">No data</p> : (
        <ul className="rank">
          {rows.map(r => (
            <li key={r.name}>
              <span className="ellipsis">{r.name}</span>
              <span className="rank-bar"><i style={{ width: `${(r.count / max) * 100}%` }} /></span>
              <span className="num">{r.count}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function WazuhCard() {
  const { data: w } = useData(() => api.get<WazuhStatus>('/api/system/wazuh'), [], 30000)
  if (!w) return null
  if (!w.enabled) {
    return <div className="card wazuh-card"><span className="badge">Wazuh: not connected</span>
      <span className="muted">The portal is showing demo data. Set CG_WAZUH_ENABLED=true to connect.</span></div>
  }
  if (!w.connected) {
    return <div className="card wazuh-card"><span className="badge sev-critical">Wazuh: unreachable</span>
      <span className="error">{w.error}</span></div>
  }
  return (
    <div className="card wazuh-card">
      <span className="badge st-resolved"><i className="dot" />Wazuh {w.version} connected</span>
      <span>Agents: <strong>{w.agentsTotal}</strong> total · <strong>{w.agentsActive}</strong> active · <strong>{w.agentsDisconnected}</strong> disconnected</span>
      {w.agentsTotal === 0 && <span className="muted">No agents yet. Phase 3 enrolls the first 2-3 devices.</span>}
    </div>
  )
}
