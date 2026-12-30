import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useData } from '../hooks'
import { useToast } from '../components/Toast'
import { AddDeviceDialog } from '../components/AddDeviceDialog'
import { ReasonDialog } from '../components/ReasonDialog'
import { DeviceStatusBadge } from '../components/Badges'
import { PLATFORM_LABELS } from '../enrollCommands'
import { ago, fmtDate } from '../format'
import type { EnrollmentTokenView, TokenStatus } from '../types'

const STATUS_TEXT: Record<TokenStatus, string> = { ACTIVE: 'Can enroll', USED: 'Used', EXPIRED: 'Expired', REVOKED: 'Revoked' }

export function EnrollmentPage() {
  const { data, error, reload } = useData(() => api.get<{ tokens: EnrollmentTokenView[]; warning: string | null }>('/api/enrollment/tokens'), [], 30000)
  const [adding, setAdding] = useState(false)
  const [revoking, setRevoking] = useState<EnrollmentTokenView | null>(null)
  const [onlyOpen, setOnlyOpen] = useState(false)
  const toast = useToast()

  const tokens = (data?.tokens ?? []).filter(t => !onlyOpen || t.status === 'ACTIVE')
  const open = (data?.tokens ?? []).filter(t => t.status === 'ACTIVE').length
  const outside = (data?.tokens ?? []).filter(t => !t.managed && t.status === 'ACTIVE').length

  return (
    <div className="page">
      <header className="page-head">
        <h1>Device enrollment</h1>
        <div className="row">
          <label className="row hint"><input type="checkbox" checked={onlyOpen} onChange={e => setOnlyOpen(e.target.checked)} /> Only tokens that can still enroll</label>
          <button className="btn btn-primary" onClick={() => setAdding(true)}>+ Add device</button>
        </div>
      </header>

      <div className="card help-grid">
        <div><h4>Add a device</h4><p className="hint">"+ Add device" makes a one-time token and the install command. The device then appears under Devices by itself.</p></div>
        <div><h4>Token given out by mistake</h4><p className="hint"><strong>Revoke</strong> it below. From that moment nobody can enroll with it.</p></div>
        <div><h4>Employee leaves · laptop lost or reinstalled</h4><p className="hint">Devices → the device → <strong>Remove access</strong>. Its Wazuh key is deleted, so it can never send data again.</p></div>
        <div><h4>Device hacked</h4><p className="hint">Devices → the device → <strong>Isolate</strong> first (monitoring keeps running so you can see what the attacker does), then investigate. Also disable the person's portal account under Users if needed.</p></div>
      </div>

      {error && <p className="error">{error}</p>}
      {data?.warning && <p className="warn-box">{data.warning}</p>}
      {outside > 0 && <p className="warn-box">{outside} usable token(s) were created outside the portal (Wazuh CLI or dashboard). Revoke them if nobody needs them.</p>}

      <div className="card table-wrap">
        <table className="table">
          <thead>
            <tr><th>Device</th><th>Used by</th><th>OS</th><th>Token</th><th>Created</th><th>Created by</th><th>Expires</th><th>Uses</th><th>Device now</th><th /></tr>
          </thead>
          <tbody>
            {tokens.map(t => (
              <tr key={t.tokenId}>
                <td className="nowrap"><strong>{t.deviceName}</strong>{!t.managed && <span className="tag tag-warn" title={t.note ?? ''}>outside portal</span>}
                  {t.note && t.managed && <div className="hint">{t.note}</div>}</td>
                <td>{t.owner ?? '—'}</td>
                <td className="nowrap">{t.platform ? PLATFORM_LABELS[t.platform] : '—'}</td>
                <td className="nowrap"><span className={`badge tok-${t.status.toLowerCase()}`}>{STATUS_TEXT[t.status]}</span>
                  {t.status === 'REVOKED' && t.revokedBy && <div className="hint" title={t.revokeReason ?? ''}>by {t.revokedBy}{t.revokedAt ? `, ${ago(t.revokedAt)}` : ''}</div>}</td>
                <td className="nowrap" title={fmtDate(t.createdAt)}>{ago(t.createdAt)}</td>
                <td>{t.createdBy}</td>
                <td className="nowrap">{fmtDate(t.expiresAt)}</td>
                <td className="num">{t.uses}/{t.maxUses === 0 ? '∞' : t.maxUses}</td>
                <td>{t.deviceStatus ? <Link to="/devices"><DeviceStatusBadge status={t.deviceStatus} /></Link> : <span className="muted">not enrolled</span>}</td>
                <td>{t.status === 'ACTIVE' && <button className="btn btn-sm btn-danger" onClick={() => setRevoking(t)}>Revoke</button>}</td>
              </tr>
            ))}
            {data && tokens.length === 0 && <tr><td colSpan={10} className="center muted">No tokens yet. Use "+ Add device".</td></tr>}
          </tbody>
        </table>
      </div>
      <p className="hint">{open} token(s) can still enroll a device. Tokens are single-use and expire on their own; the token text is never stored.</p>

      {adding && <AddDeviceDialog onClose={() => { setAdding(false); reload() }} onChanged={reload} />}
      {revoking && (
        <ReasonDialog title={`Revoke token for ${revoking.deviceName}`} confirmLabel="Revoke token" danger
          onClose={() => setRevoking(null)}
          onConfirm={async reason => {
            await api.post(`/api/enrollment/tokens/${encodeURIComponent(revoking.tokenId)}/revoke`, { reason })
            toast('ok', `Token for ${revoking.deviceName} revoked`)
            reload()
          }}>
          <p>Nobody will be able to enroll a device with this token any more. A device that already enrolled with it keeps working;
            to cut that device off, use <strong>Remove access</strong> on the Devices page.</p>
        </ReasonDialog>
      )}
    </div>
  )
}
