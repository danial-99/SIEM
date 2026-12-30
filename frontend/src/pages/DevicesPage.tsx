import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useData } from '../hooks'
import type { Device, DeviceCategory } from '../types'
import { DeviceStatusBadge } from '../components/Badges'
import { Modal } from '../components/Modal'
import { ResponseButtons } from '../components/ResponseButtons'
import { AddDeviceDialog } from '../components/AddDeviceDialog'
import { DeviceFormDialog } from '../components/DeviceFormDialog'
import { ReasonDialog } from '../components/ReasonDialog'
import { useToast } from '../components/Toast'
import { useAuth } from '../auth'
import { ago, fmtDate, label } from '../format'

const CATEGORIES: DeviceCategory[] = ['LAPTOP', 'SERVER', 'FIREWALL', 'NETWORK', 'SIEM']

export function DevicesPage() {
  const { data, error, reload } = useData(() => api.get<Device[]>('/api/devices'), [], 30000)
  const [category, setCategory] = useState('')
  const [os, setOs] = useState('')
  const [q, setQ] = useState('')
  const [openId, setOpenId] = useState<number | null>(null)
  const [adding, setAdding] = useState(false)
  const [choosing, setChoosing] = useState(false)
  const [manual, setManual] = useState(false)
  const [editing, setEditing] = useState<Device | null>(null)
  const [deleting, setDeleting] = useState<Device | null>(null)
  const [removing, setRemoving] = useState<Device | null>(null)
  const { can } = useAuth()
  const toast = useToast()
  const isAdmin = can('ADMIN')

  const osFamilies = useMemo(() => [...new Set((data ?? []).map(d => osFamily(d.os)))].sort(), [data])
  const rows = (data ?? []).filter(d =>
    (!category || d.category === category) &&
    (!os || osFamily(d.os) === os) &&
    (!q || `${d.hostname} ${d.ipAddress} ${d.owner ?? ''} ${d.department ?? ''}`.toLowerCase().includes(q.toLowerCase())))
  const open = data?.find(d => d.id === openId) ?? null
  const agents = (data ?? []).filter(d => d.wazuhAgentId && !d.protectedAsset).length

  return (
    <div className="page">
      <header className="page-head">
        <h1>Devices</h1>
        <div className="row">
          <span className="muted">{data ? `${data.length} total · ${agents} Wazuh agents` : ''}</span>
          {isAdmin && <button className="btn btn-primary" onClick={() => setChoosing(true)}>+ Add device</button>}
        </div>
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
          <input type="search" className="grow" placeholder="Hostname, IP, user or department" value={q} onChange={e => setQ(e.target.value)} aria-label="Search" />
        </div>
      </div>
      {error && <p className="error">{error}</p>}
      <div className="card table-wrap">
        <table className="table">
          <thead>
            <tr><th>Hostname</th><th>Status</th><th>Used by</th><th>IP</th><th>OS</th><th>Type</th><th>Collector</th><th>Open alerts</th><th>Last seen</th></tr>
          </thead>
          <tbody>
            {rows.map(d => (
              <tr key={d.id} className="clickable" onClick={() => setOpenId(d.id)}>
                <td className="nowrap"><strong>{d.hostname}</strong>{d.protectedAsset && <span className="tag" title="Protected asset">🔒</span>}
                  {d.note && <span className="tag tag-warn" title={d.note}>!</span>}</td>
                <td><DeviceStatusBadge status={d.status} /></td>
                <td>{d.owner ?? '—'}{d.department && <div className="hint">{d.department}</div>}</td>
                <td className="mono">{d.ipAddress}</td>
                <td className="nowrap">{d.os}</td>
                <td>{label(d.category)}</td>
                <td className="nowrap">{d.collector}{d.agentVersion ? ` ${d.agentVersion}` : ''}</td>
                <td className="num">{d.openAlerts > 0 ? <span className="pill">{d.openAlerts}</span> : '0'}</td>
                <td className="nowrap" title={fmtDate(d.lastSeen)}>{ago(d.lastSeen)}</td>
              </tr>
            ))}
            {data && rows.length === 0 && <tr><td colSpan={9} className="center muted">No devices found{isAdmin ? '. Use "+ Add device".' : ''}</td></tr>}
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
              <dt>Used by</dt><dd>{open.owner ?? '—'}</dd>
              <dt>Department</dt><dd>{open.department ?? '—'}</dd>
              <dt>Location</dt><dd>{open.location ?? '—'}</dd>
              <dt>Last seen</dt><dd>{fmtDate(open.lastSeen)}</dd>
            </dl>
            {isAdmin && !open.protectedAsset && (
              <div className="row wrap">
                <button className="btn btn-sm" onClick={() => setEditing(open)}>Edit details</button>
                {open.status === 'UNMONITORED' && <button className="btn btn-sm btn-danger" onClick={() => setDeleting(open)}>Delete</button>}
                {open.status === 'UNMONITORED' && <button className="btn btn-sm btn-primary" onClick={() => setAdding(true)}>Install agent (token)</button>}
              </div>
            )}
            {open.status === 'UNMONITORED' && <p className="hint">Entered by hand: nothing is monitored on this device yet. Install the Wazuh agent with the same name to start.</p>}
            {open.status !== 'REMOVED' && open.status !== 'UNMONITORED' && (
              <div className="section">
                <h4>Response</h4>
                <ResponseButtons device={open} onDone={reload} />
              </div>
            )}
            {isAdmin && open.wazuhAgentId && !open.protectedAsset && open.status !== 'REMOVED' && (
              <div className="section stack">
                <h4>Access</h4>
                <p className="hint"><strong>Hacked?</strong> Use Isolate above: the device keeps reporting, so you can follow the attacker.<br />
                  <strong>Employee leaving, laptop lost or being reinstalled?</strong> Remove access: the Wazuh key is deleted and the device can never send data again.
                  Enrolling it later needs a new token.</p>
                <div><button className="btn btn-danger" onClick={() => setRemoving(open)}>Remove access</button></div>
              </div>
            )}
            {open.status === 'REMOVED' && isAdmin && (
              <div className="section stack">
                <p className="hint">This device has no Wazuh access any more. Its history (alerts, audit) is kept.</p>
                <div><button className="btn" onClick={() => setAdding(true)}>Enroll it again (new token)</button></div>
              </div>
            )}
            <Link to={`/alerts?q=${encodeURIComponent(open.hostname)}`} className="btn btn-ghost">Alerts for this device ({open.openAlerts} open) →</Link>
          </div>
        </Modal>
      )}

      {choosing && (
        <Modal title="Add device" onClose={() => setChoosing(false)}>
          <div className="choice">
            <button onClick={() => { setChoosing(false); setAdding(true) }}>
              <strong>With Wazuh agent (monitored)</strong>
              <span className="hint">One-time token and install command. Logs, alerts and the IP come in by themselves.</span>
            </button>
            <button onClick={() => { setChoosing(false); setManual(true) }}>
              <strong>By hand (asset list only)</strong>
              <span className="hint">Name, user, IP, department and location. Not monitored until an agent is installed.</span>
            </button>
          </div>
        </Modal>
      )}
      {manual && <DeviceFormDialog onClose={() => setManual(false)} onSaved={d => { setManual(false); reload(); setOpenId(d.id) }} />}
      {editing && <DeviceFormDialog device={editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload() }} />}
      {deleting && (
        <ReasonDialog title={`Delete ${deleting.hostname}`} confirmLabel="Delete" danger confirmText={deleting.hostname}
          onClose={() => setDeleting(null)}
          onConfirm={async reason => {
            await api.post(`/api/devices/${deleting.id}/delete`, { reason })
            toast('ok', `${deleting.hostname} deleted`)
            setOpenId(null)
            reload()
          }}>
          <p>Removes this hand-entered device from the list. It never had an agent, so no monitoring data is lost.</p>
        </ReasonDialog>
      )}
      {adding && <AddDeviceDialog initialName={open && (open.status === 'REMOVED' || open.status === 'UNMONITORED') ? open.hostname : undefined}
        onClose={() => { setAdding(false); reload() }} onChanged={reload} />}
      {removing && (
        <ReasonDialog title={`Remove access: ${removing.hostname}`} confirmLabel="Remove access" danger confirmText={removing.hostname}
          onClose={() => setRemoving(null)}
          onConfirm={async (reason, typed) => {
            await api.post(`/api/enrollment/devices/${removing.id}/remove-access`, { reason, confirm: typed })
            toast('ok', `${removing.hostname}: Wazuh access removed`)
            setOpenId(null)
            reload()
          }}>
          <p>Deletes Wazuh agent <code>{removing.wazuhAgentId}</code> and its key on the manager. From now on {removing.hostname} cannot send
            any data or reconnect, even if the agent is still installed. Open enrollment tokens for this name are revoked too.</p>
          <p className="hint">Afterwards, uninstall the agent on the device if you still have it (Settings &gt; Apps &gt; Wazuh Agent).</p>
        </ReasonDialog>
      )}
    </div>
  )
}

function osFamily(os: string): string {
  if (os.includes('Windows')) return 'Windows'
  if (os.includes('macOS')) return 'macOS'
  if (os.startsWith('Ubuntu')) return 'Ubuntu'
  if (os.startsWith('Red Hat')) return 'Red Hat'
  if (os.startsWith('CentOS 7')) return 'CentOS 7'
  if (os.startsWith('CentOS Linux 8')) return 'CentOS 8'
  if (os.startsWith('CentOS Stream')) return 'CentOS Stream 9'
  return 'Network / other'
}
