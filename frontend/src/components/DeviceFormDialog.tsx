import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { Modal } from './Modal'
import { useToast } from './Toast'
import type { Device, DeviceCategory } from '../types'

const CATEGORIES: DeviceCategory[] = ['LAPTOP', 'SERVER', 'FIREWALL', 'NETWORK', 'SIEM']
const CATEGORY_LABELS: Record<DeviceCategory, string> = { LAPTOP: 'Laptop / desktop', SERVER: 'Server', FIREWALL: 'Firewall', NETWORK: 'Switch / router', SIEM: 'Security sensor' }

/**
 * Add a device by hand (no agent yet), or edit an existing one. For a device with a Wazuh agent the
 * name, IP and OS come from the agent, so only "who / where" fields can be edited.
 */
export function DeviceFormDialog({ device, onClose, onSaved }: { device?: Device; onClose: () => void; onSaved: (d: Device) => void }) {
  const agent = !!device?.wazuhAgentId && device.status !== 'REMOVED'
  const [hostname, setHostname] = useState(device?.hostname ?? '')
  const [ip, setIp] = useState(device?.ipAddress ?? '')
  const [os, setOs] = useState(device?.os ?? 'Windows 11')
  const [category, setCategory] = useState<DeviceCategory>(device?.category ?? 'LAPTOP')
  const [owner, setOwner] = useState(device?.owner ?? '')
  const [department, setDepartment] = useState(device?.department ?? '')
  const [location, setLocation] = useState(device?.location ?? '')
  const [note, setNote] = useState(device?.note ?? '')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const toast = useToast()

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setErr(null)
    const body = {
      hostname: agent ? null : hostname.trim(), ipAddress: agent ? null : ip.trim(), os: agent ? null : os.trim(),
      category, owner, department, location, note,
    }
    try {
      const d = device ? await api.patch<Device>(`/api/devices/${device.id}`, body) : await api.post<Device>('/api/devices', body)
      toast('ok', device ? `${d.hostname} updated` : `${d.hostname} added`)
      onSaved(d)
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title={device ? `Edit ${device.hostname}` : 'Add device by hand'} onClose={onClose} wide>
      <form className="stack" onSubmit={save}>
        {!device && <p className="hint">For the asset list: who uses which device and where. It is <strong>not monitored</strong> until a Wazuh agent
          with the <strong>same name</strong> is installed; then it switches to Online by itself and keeps these details.</p>}
        {agent && <p className="hint">Name, IP and OS come from the Wazuh agent and update every minute, so they cannot be edited here.</p>}
        <div className="grid-form">
          <label className="field"><span>Device name</span>
            <input value={hostname} onChange={e => setHostname(e.target.value)} disabled={agent} required={!agent} maxLength={64}
              placeholder="lt-ali" pattern="[A-Za-z0-9._\-]{2,64}" title="2-64 letters, digits, dot, dash or underscore" autoFocus={!device} />
          </label>
          <label className="field"><span>IP address</span>
            <input value={ip} onChange={e => setIp(e.target.value)} disabled={agent} required={!agent} maxLength={45} placeholder="192.168.5.40" className="mono" />
          </label>
          <label className="field"><span>Operating system</span>
            <input value={os} onChange={e => setOs(e.target.value)} disabled={agent} maxLength={60} placeholder="Windows 11 Pro" />
          </label>
          <label className="field"><span>Type</span>
            <select value={category} onChange={e => setCategory(e.target.value as DeviceCategory)}>
              {CATEGORIES.map(c => <option key={c} value={c}>{CATEGORY_LABELS[c]}</option>)}
            </select>
          </label>
          <label className="field"><span>Used by (name / username)</span>
            <input value={owner} onChange={e => setOwner(e.target.value)} maxLength={80} placeholder="Ali Khan (ali.khan)" autoFocus={!!device} />
          </label>
          <label className="field"><span>Department</span>
            <input value={department} onChange={e => setDepartment(e.target.value)} maxLength={60} placeholder="Finance" list="cg-departments" />
            <datalist id="cg-departments">
              {['IT', 'Cybersecurity', 'Operations', 'DevOps', 'Development', 'Project management', 'Administration', 'HR', 'Finance'].map(d => <option key={d} value={d} />)}
            </datalist>
          </label>
          <label className="field"><span>Location</span>
            <input value={location} onChange={e => setLocation(e.target.value)} maxLength={80} placeholder="Office, 2nd floor" />
          </label>
          <label className="field"><span>Note</span>
            <input value={note} onChange={e => setNote(e.target.value)} maxLength={200} placeholder="Asset tag CG-0042" />
          </label>
        </div>
        {!agent && <p className="hint">Office laptops get their IP from DHCP, so it can change. Ask the network admin to reserve the IP
          for this device in the router, or install the agent: then the IP updates by itself.</p>}
        {err && <p className="error">{err}</p>}
        <div className="row end">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save'}</button>
        </div>
      </form>
    </Modal>
  )
}
