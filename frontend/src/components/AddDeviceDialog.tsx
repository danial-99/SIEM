import { useEffect, useState, type FormEvent } from 'react'
import { api } from '../api'
import { useData } from '../hooks'
import { Modal } from './Modal'
import { useToast } from './Toast'
import { PLATFORM_LABELS, WHERE_TO_RUN, installCommand } from '../enrollCommands'
import type { Device, EnrollPlatform, EnrollmentOptions, EnrollmentTokenView } from '../types'

interface Created { token: string; view: EnrollmentTokenView }

const TTL_OPTIONS = [
  { hours: 4, label: '4 hours' },
  { hours: 24, label: '1 day' },
  { hours: 48, label: '2 days' },
  { hours: 168, label: '7 days' },
]

/** Add device: one-time Wazuh enrollment token + the install command, then waits for the device to connect. */
export function AddDeviceDialog({ onClose, onChanged, initialName }: { onClose: () => void; onChanged?: () => void; initialName?: string }) {
  const { data: opts, error: optsError } = useData(() => api.get<EnrollmentOptions>('/api/enrollment/options'), [])
  const [name, setName] = useState(initialName ?? '')
  const [platform, setPlatform] = useState<EnrollPlatform>('WINDOWS')
  const [owner, setOwner] = useState('')
  const [address, setAddress] = useState('')
  const [ttl, setTtl] = useState(48)
  const [note, setNote] = useState('')
  const [deviceIp, setDeviceIp] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [created, setCreated] = useState<Created | null>(null)
  const toast = useToast()

  useEffect(() => { if (opts && !address) setAddress(opts.addresses[0] ?? '') }, [opts, address])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setErr(null)
    try {
      // Optional: put the device on the list right away (who uses it, its current IP). The agent updates it later.
      if (deviceIp.trim()) {
        const existing = await api.get<Device[]>('/api/devices')
        if (!existing.some(d => d.hostname.toLowerCase() === name.trim().toLowerCase())) {
          await api.post('/api/devices', { hostname: name.trim(), ipAddress: deviceIp.trim(), os: PLATFORM_LABELS[platform],
            category: platform.startsWith('LINUX') ? 'SERVER' : 'LAPTOP', owner: owner.trim() || null, note: note.trim() || null })
        }
      }
      const r = await api.post<Created>('/api/enrollment/tokens', {
        deviceName: name.trim(), platform, owner: owner.trim() || null, address, ttlHours: ttl, note: note.trim() || null,
      })
      setCreated(r)
      onChanged?.()
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x))
    } finally {
      setBusy(false)
    }
  }

  const close = () => {
    if (created && !window.confirm('The install command will not be shown again. Close anyway?')) return
    onClose()
  }

  return (
    <Modal title={created ? `Install the agent on ${created.view.deviceName}` : 'Add device'} onClose={close} wide>
      {!created ? (
        <form className="stack" onSubmit={submit}>
          <p className="hint">Creates a one-time Wazuh enrollment token and the command to run on the new device. Only company-owned
            devices, and for an employee's device only after they have signed the monitoring policy.</p>
          {optsError && <p className="error">{optsError}</p>}
          {opts && !opts.wazuhConnected && <p className="warn-box">The portal is not connected to Wazuh, so no token can be created.</p>}
          <div className="grid-form">
            <label className="field"><span>Device name</span>
              <input value={name} onChange={e => setName(e.target.value)} placeholder="lt-ali" maxLength={64} required autoFocus
                pattern="[A-Za-z0-9._\-]{2,64}" title="2-64 letters, digits, dot, dash or underscore" />
            </label>
            <label className="field"><span>Operating system</span>
              <select value={platform} onChange={e => setPlatform(e.target.value as EnrollPlatform)}>
                {(opts?.platforms ?? ['WINDOWS']).map(p => <option key={p} value={p}>{PLATFORM_LABELS[p]}</option>)}
              </select>
            </label>
            <label className="field"><span>Used by (name / username)</span>
              <input value={owner} onChange={e => setOwner(e.target.value)} placeholder="Ali Khan (ali.khan)" maxLength={80} />
            </label>
            <label className="field"><span>Device IP (optional)</span>
              <input value={deviceIp} onChange={e => setDeviceIp(e.target.value)} placeholder="192.168.5.40" maxLength={45} className="mono" />
              <small className="hint">Puts the device on the list now. Once the agent connects, its real IP replaces this and stays up to date.</small>
            </label>
            <label className="field"><span>Wazuh server address (where the agent connects)</span>
              <select value={address} onChange={e => setAddress(e.target.value)} disabled={!opts?.addresses.length}>
                {(opts?.addresses ?? []).map(a => <option key={a} value={a}>{opts?.addressLabels?.[a] && opts.addressLabels[a] !== a ? `${a} · ${opts.addressLabels[a]}` : a}</option>)}
              </select>
              <small className="hint">The <strong>server's</strong> IP, not the device's. Pick the network the device is on: office
                laptops use the office Wi-Fi / LAN address.</small>
            </label>
            <label className="field"><span>Token valid for</span>
              <select value={ttl} onChange={e => setTtl(Number(e.target.value))}>
                {TTL_OPTIONS.map(t => <option key={t.hours} value={t.hours}>{t.label}</option>)}
              </select>
            </label>
            <label className="field"><span>Note (optional)</span>
              <input value={note} onChange={e => setNote(e.target.value)} placeholder="New laptop for finance" maxLength={200} />
            </label>
          </div>
          {opts && opts.addresses.length === 0 && <p className="warn-box">No manager address configured: set CG_WAZUH_AGENT_ADDRESSES in .env.</p>}
          <p className="hint">The device joins the Wazuh group <code>{opts?.groups[platform] ?? '…'}</code> (privacy-policy settings). The token works once.</p>
          {err && <p className="error">{err}</p>}
          <div className="row end">
            <button type="button" className="btn" onClick={onClose}>Cancel</button>
            <button className="btn btn-primary" disabled={busy || !opts?.wazuhConnected || !opts?.addresses.length}>{busy ? 'Creating…' : 'Create token'}</button>
          </div>
        </form>
      ) : (
        <InstallStep created={created} version={opts?.agentVersion ?? '5.0.0'} onCopied={() => toast('ok', 'Copied')} onDone={onClose} />
      )}
    </Modal>
  )
}

function InstallStep({ created, version, onCopied, onDone }: { created: Created; version: string; onCopied: () => void; onDone: () => void }) {
  const v = created.view
  const platform = (v.platform ?? 'WINDOWS') as EnrollPlatform
  const cmd = installCommand(platform, created.token, v.deviceName, v.group ?? 'default', version)
  const [connected, setConnected] = useState<Device | null>(null)

  // Poll until the new device shows up as active (the portal syncs agents every minute).
  useEffect(() => {
    if (connected) return
    const t = setInterval(async () => {
      try {
        const list = await api.get<Device[]>('/api/devices')
        const d = list.find(x => x.hostname.toLowerCase() === v.deviceName.toLowerCase() && x.status === 'ACTIVE')
        if (d) setConnected(d)
      } catch { /* keep waiting */ }
    }, 10000)
    return () => clearInterval(t)
  }, [connected, v.deviceName])

  const copy = async (text: string) => {
    try { await navigator.clipboard.writeText(text); onCopied() } catch { window.prompt('Copy:', text) }
  }

  return (
    <div className="stack">
      <p className="warn-box">This is the only time the token is shown. Send the command privately (not in a group chat or email list).
        It works once and expires {v.expiresAt ? new Date(v.expiresAt).toLocaleString('en-GB') : 'soon'}.</p>
      <div>
        <div className="row between"><strong>{WHERE_TO_RUN[platform]}</strong>
          <button className="btn btn-sm btn-primary" onClick={() => copy(cmd)}>Copy command</button></div>
        <pre className="cmd mono">{cmd}</pre>
      </div>
      <details>
        <summary>Only the token (for the Wazuh agent's "Enroll" window)</summary>
        <div className="row"><code className="cmd mono grow break">{created.token}</code><button className="btn btn-sm" onClick={() => copy(created.token)}>Copy</button></div>
      </details>
      <p className="hint">The device needs to reach <code>{v.address}:1517</code> (same office network). The command downloads the
        official Wazuh {version} package and checks it before installing.</p>
      <div className={`connect-status ${connected ? 'ok' : ''}`}>
        {connected
          ? <><strong>✅ {connected.hostname} is connected</strong> (agent {connected.wazuhAgentId}). It now appears under Devices.</>
          : <><span className="spinner" aria-hidden="true" /> Waiting for <strong>{v.deviceName}</strong> to connect… (checked every 10 seconds)</>}
      </div>
      <div className="row end"><button className="btn btn-primary" onClick={onDone}>{connected ? 'Done' : 'Close (keep waiting in Device enrollment)'}</button></div>
    </div>
  )
}
