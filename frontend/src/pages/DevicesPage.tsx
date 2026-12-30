import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useData } from '../hooks'
import type { Device, DeviceCategory } from '../types'
import { DeviceStatusBadge } from '../components/Badges'
import { Modal } from '../components/Modal'
import { ResponseButtons } from '../components/ResponseButtons'
import { ago, fmtDate, label } from '../format'

const CATEGORIES: DeviceCategory[] = ['LAPTOP', 'SERVER', 'FIREWALL', 'NETWORK', 'SIEM']

export function DevicesPage() {
  const { data, error, reload } = useData(() => api.get<Device[]>('/api/devices'), [], 30000)
  const [category, setCategory] = useState('')
  const [os, setOs] = useState('')
  const [q, setQ] = useState('')
  const [openId, setOpenId] = useState<number | null>(null)

  const osFamilies = useMemo(() => [...new Set((data ?? []).map(d => osFamily(d.os)))].sort(), [data])
  const rows = (data ?? []).filter(d =>
    (!category || d.category === category) &&
    (!os || osFamily(d.os) === os) &&
    (!q || `${d.hostname} ${d.ipAddress} ${d.owner ?? ''}`.toLowerCase().includes(q.toLowerCase())))
  const open = data?.find(d => d.id === openId) ?? null
  const agents = (data ?? []).filter(d => d.wazuhAgentId && !d.protectedAsset).length

  return (
    <div className="page">
      <header className="page-head">
        <h1>Devices</h1>
        <span className="muted">{data ? `${data.length} total · ${agents} Wazuh agents` : ''}</span>
      </header>
      <div className="card filters">
        <div className="row wrap">
          <select value={category} onChange={e => setCategory(e.target.value)} aria-label="Category">
            <option value="">All types</option>
            {CATEGORIES.map(c => <option key={c} value={c}>{label(c)}</option>)}
          </select>
          <select value={os} onChange={e => setOs(e.target.value)} aria-label="Operating system">
            <option value="">All OS</option>
            {osFamilies.map(o => <option key={o}>{o}</option>)}
          </select>
          <input type="search" className="grow" placeholder="Hostname, IP or owner" value={q} onChange={e => setQ(e.target.value)} aria-label="Search" />
        </div>
      </div>
      {error && <p className="error">{error}</p>}
      <div className="card table-wrap">
        <table className="table">
          <thead>
            <tr><th>Hostname</th><th>Status</th><th>IP</th><th>OS</th><th>Type</th><th>Collector</th><th>Location</th><th>Open alerts</th><th>Last seen</th></tr>
          </thead>
          <tbody>
            {rows.map(d => (
              <tr key={d.id} className="clickable" onClick={() => setOpenId(d.id)}>
                <td className="nowrap"><strong>{d.hostname}</strong>{d.protectedAsset && <span className="tag" title="Protected asset">🔒</span>}
                  {d.note && <span className="tag tag-warn" title={d.note}>!</span>}</td>
                <td><DeviceStatusBadge status={d.status} /></td>
                <td className="mono">{d.ipAddress}</td>
                <td className="nowrap">{d.os}</td>
                <td>{label(d.category)}</td>
                <td className="nowrap">{d.collector}{d.agentVersion ? ` ${d.agentVersion}` : ''}</td>
                <td>{d.location ?? '—'}</td>
                <td className="num">{d.openAlerts > 0 ? <span className="pill">{d.openAlerts}</span> : '0'}</td>
                <td className="nowrap" title={fmtDate(d.lastSeen)}>{ago(d.lastSeen)}</td>
              </tr>
            ))}
            {data && rows.length === 0 && <tr><td colSpan={9} className="center muted">No devices found</td></tr>}
          </tbody>
        </table>
      </div>

      {open && (
        <Modal title={open.hostname} onClose={() => setOpenId(null)} wide>
          <div className="stack">
            <div className="row wrap"><DeviceStatusBadge status={open.status} />{open.protectedAsset && <span className="badge">Protected asset</span>}</div>
            {open.note && <p className="warn-box">{open.note}</p>}
            <dl className="kv">
              <dt>IP</dt><dd className="mono">{open.ipAddress}</dd>
              <dt>OS</dt><dd>{open.os}</dd>
              <dt>Type</dt><dd>{label(open.category)}</dd>
              <dt>Data source</dt><dd>{open.collector}{open.agentVersion ? ` (v${open.agentVersion})` : ''}</dd>
              <dt>Wazuh agent ID</dt><dd>{open.wazuhAgentId ?? '—'}</dd>
              <dt>Owner</dt><dd>{open.owner ?? '—'}</dd>
              <dt>Location</dt><dd>{open.location ?? '—'}</dd>
              <dt>Last seen</dt><dd>{fmtDate(open.lastSeen)}</dd>
            </dl>
            <div className="section">
              <h4>Response</h4>
              <ResponseButtons device={open} onDone={reload} />
            </div>
            <Link to={`/alerts?q=${encodeURIComponent(open.hostname)}`} className="btn btn-ghost">Alerts for this device ({open.openAlerts} open) →</Link>
          </div>
        </Modal>
      )}
    </div>
  )
}

function osFamily(os: string): string {
  if (os.startsWith('Windows')) return 'Windows'
  if (os.startsWith('macOS')) return 'macOS'
  if (os.startsWith('Ubuntu')) return 'Ubuntu'
  if (os.startsWith('Red Hat')) return 'Red Hat'
  if (os.startsWith('CentOS 7')) return 'CentOS 7'
  if (os.startsWith('CentOS Linux 8')) return 'CentOS 8'
  if (os.startsWith('CentOS Stream')) return 'CentOS Stream 9'
  return 'Network / other'
}
