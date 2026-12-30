import type { AlertStatus, DeviceStatus, Severity } from '../types'
import { label } from '../format'

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity.toLowerCase()}`}>{label(severity)}</span>
}

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  return <span className={`badge st-${status.toLowerCase()}`}>{label(status)}</span>
}

export function DeviceStatusBadge({ status }: { status: DeviceStatus }) {
  const text = { ACTIVE: 'Online', DISCONNECTED: 'Offline', ISOLATED: 'Isolated', REMOVED: 'Access removed', UNMONITORED: 'No agent yet' }[status]
  return <span className={`badge dev-${status.toLowerCase()}`}><i className="dot" />{text}</span>
}
