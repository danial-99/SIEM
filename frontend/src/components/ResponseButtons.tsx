import { useEffect, useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { useToast } from './Toast'
import { ActionDialog } from './ActionDialog'
import type { Action, DeviceRef, SystemInfo } from '../types'

let systemPromise: Promise<SystemInfo> | null = null
export function useSystem(): SystemInfo | null {
  const [s, setS] = useState<SystemInfo | null>(null)
  useEffect(() => {
    systemPromise ??= api.get<SystemInfo>('/api/system').catch(e => { systemPromise = null; throw e })
    systemPromise.then(setS).catch(() => {})
  }, [])
  return s
}

type Pending =
  | { kind: 'isolate' | 'unisolate' | 'scan'; device: DeviceRef }
  | { kind: 'block'; ip: string }

/** Isolate / Scan / Block IP buttons with role checks and a reason dialog. */
export function ResponseButtons({ device, ip, alertId, onDone, compact }: {
  device?: DeviceRef | null
  ip?: string | null
  alertId?: number
  onDone?: () => void
  compact?: boolean
}) {
  const { can } = useAuth()
  const toast = useToast()
  const system = useSystem()
  const [pending, setPending] = useState<Pending | null>(null)
  const mode = system?.responseMode ?? 'DEMO'
  const isAdmin = can('ADMIN')
  const canScan = can('ADMIN', 'ANALYST')
  const sm = compact ? 'btn-sm' : ''

  async function run(reason: string) {
    if (!pending) return
    let action: Action
    if (pending.kind === 'block') {
      action = await api.post<Action>('/api/blocked-ips', { ip: pending.ip, reason, alertId })
    } else {
      action = await api.post<Action>(`/api/devices/${pending.device.id}/${pending.kind}`, { reason, alertId })
    }
    toast(action.status === 'COMPLETED' ? 'ok' : 'error', action.resultMessage ?? action.status)
    onDone?.()
  }

  const isolatable = device && !device.protectedAsset
  return (
    <>
      <div className="row wrap">
        {device && isolatable && device.status !== 'ISOLATED' && (
          <button className={`btn btn-danger ${sm}`} disabled={!isAdmin}
                  title={isAdmin ? 'Cut the device off from the network' : 'Only ADMIN can isolate'}
                  onClick={() => setPending({ kind: 'isolate', device })}>Isolate</button>
        )}
        {device && device.status === 'ISOLATED' && (
          <button className={`btn ${sm}`} disabled={!isAdmin} onClick={() => setPending({ kind: 'unisolate', device })}>
            Remove isolation
          </button>
        )}
        {device && !device.protectedAsset && (
          <button className={`btn ${sm}`} disabled={!canScan || device.status === 'DISCONNECTED'}
                  title={!canScan ? 'VIEWER cannot scan' : device.status === 'DISCONNECTED' ? 'Device is offline' : 'Run a Wazuh scan'}
                  onClick={() => setPending({ kind: 'scan', device })}>Scan</button>
        )}
        {device?.protectedAsset && <span className="hint">Protected asset: cannot be isolated</span>}
        {ip && (
          <button className={`btn btn-warn ${sm}`} disabled={!isAdmin}
                  title={isAdmin ? `Block ${ip} on the firewall` : 'Only ADMIN can block'}
                  onClick={() => setPending({ kind: 'block', ip })}>Block {ip}</button>
        )}
      </div>
      {pending && (
        <ActionDialog
          mode={mode}
          danger={pending.kind === 'isolate' || pending.kind === 'block'}
          title={pending.kind === 'block' ? `IP block: ${pending.ip}`
            : pending.kind === 'isolate' ? `Isolate: ${pending.device.hostname}`
            : pending.kind === 'unisolate' ? `Remove isolation: ${pending.device.hostname}`
            : `Scan: ${pending.device.hostname}`}
          description={pending.kind === 'block'
            ? `All traffic from ${pending.ip} will be blocked on ${system?.blockEnforcedOn ?? 'the firewall'}. You can remove it later under "Blocked IPs".`
            : pending.kind === 'isolate'
              ? 'The device loses network access except to the Wazuh manager. The user will not be able to work.'
              : pending.kind === 'unisolate'
                ? 'Network access will be restored. Make sure the device is clean first.'
                : 'Starts a file integrity, rootkit and vulnerability scan.'}
          confirmLabel={pending.kind === 'block' ? 'Block' : pending.kind === 'isolate' ? 'Isolate'
            : pending.kind === 'unisolate' ? 'Restore network' : 'Start scan'}
          onConfirm={run}
          onClose={() => setPending(null)}
        />
      )}
    </>
  )
}
