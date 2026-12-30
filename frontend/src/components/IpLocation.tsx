import { useEffect, useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import type { Device } from '../types'

interface Lookup {
  ip: string
  privateAddress: boolean
  available: boolean
  geo: { country: string | null; countryCode: string | null; city: string | null; asn: number | null; org: string | null } | null
  label: string
}

function flag(code: string | null): string {
  if (!code || code.length !== 2) return ''
  return String.fromCodePoint(...[...code.toUpperCase()].map(c => 0x1f1a5 + c.charCodeAt(0)))
}

let devicesPromise: Promise<Device[]> | null = null

/**
 * Who is behind an IP: for a public IP its country, city and network (offline GeoIP); for an office IP the
 * device and the person using it, from the Devices list. A person's name is never known for an outside IP.
 */
export function IpLocation({ ip }: { ip: string | null | undefined }) {
  const { can } = useAuth()
  const [text, setText] = useState<string | null>(null)
  useEffect(() => {
    let alive = true
    setText(null)
    if (!ip || !can('ADMIN', 'ANALYST')) return
    api.get<Lookup>(`/api/geoip/lookup?ip=${encodeURIComponent(ip)}`).then(async r => {
      if (!alive) return
      if (r.privateAddress) {
        devicesPromise ??= api.get<Device[]>('/api/devices').catch(e => { devicesPromise = null; throw e })
        const d = (await devicesPromise).find(x => x.ipAddress === ip)
        if (alive) setText(d ? `Office device ${d.hostname}${d.owner ? ` · used by ${d.owner}` : ''}${d.department ? ` (${d.department})` : ''}` : 'Office / private address (no device with this IP)')
      } else {
        setText(r.geo ? `${flag(r.geo.countryCode)} ${r.label} · IP data by DB-IP` : r.label)
      }
    }).catch(() => {})
    return () => { alive = false }
  }, [ip, can])
  if (!ip || !text) return null
  return <span className="hint ip-loc">{text}</span>
}
