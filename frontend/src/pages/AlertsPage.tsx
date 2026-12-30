import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, qs } from '../api'
import { useAuth } from '../auth'
import { useData } from '../hooks'
import { ALERT_STATUSES, SEVERITIES, type Alert, type AlertStatus, type Page } from '../types'
import { AlertStatusBadge, SeverityBadge } from '../components/Badges'
import { Modal } from '../components/Modal'
import { ResponseButtons } from '../components/ResponseButtons'
import { useToast } from '../components/Toast'
import { ago, fmtDate, label } from '../format'
import { IpLocation } from '../components/IpLocation'

const SOURCES = ['WAZUH', 'SURICATA', 'ZEEK', 'FORTIGATE', 'ASA', 'PFSENSE']
const PAGE_SIZE = 50

export function AlertsPage() {
  const [params, setParams] = useSearchParams()
  const severity = params.getAll('severity')
  const status = params.getAll('status')
  const source = params.get('source') ?? ''
  const hours = params.get('hours') ?? ''
  const q = params.get('q') ?? ''
  const page = Number(params.get('page') ?? 0)
  const openId = params.get('open')
  const [search, setSearch] = useState(q)

  useEffect(() => setSearch(q), [q])

  const { data, error, loading, reload } = useData(
    () => api.get<Page<Alert>>('/api/alerts' + qs({ severity, status, source, hours, q, page, size: PAGE_SIZE })),
    [params.toString()], 20000)

  function update(changes: Record<string, string | string[] | null>) {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) {
      next.delete(k)
      if (Array.isArray(v)) v.forEach(x => next.append(k, x))
      else if (v) next.set(k, v)
    }
    if (!('page' in changes)) next.delete('page')
    setParams(next)
  }

  const toggle = (key: string, list: string[], v: string) =>
    update({ [key]: list.includes(v) ? list.filter(x => x !== v) : [...list, v] })

  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1

  return (
    <div className="page">
      <header className="page-head">
        <h1>Alerts</h1>
        <span className="muted">{data ? `${data.total} alerts` : ''}</span>
      </header>

      <div className="card filters">
        <div className="chips" aria-label="Severity">
          {SEVERITIES.map(s => (
            <button key={s} className={`chip ${severity.includes(s) ? 'on' : ''} chip-${s.toLowerCase()}`}
                    onClick={() => toggle('severity', severity, s)} aria-pressed={severity.includes(s)}>{label(s)}</button>
          ))}
        </div>
        <div className="chips" aria-label="Status">
          {ALERT_STATUSES.map(s => (
            <button key={s} className={`chip ${status.includes(s) ? 'on' : ''}`}
                    onClick={() => toggle('status', status, s)} aria-pressed={status.includes(s)}>{label(s)}</button>
          ))}
        </div>
        <div className="row wrap">
          <select value={source} onChange={e => update({ source: e.target.value })} aria-label="Source">
            <option value="">All sources</option>
            {SOURCES.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={hours} onChange={e => update({ hours: e.target.value })} aria-label="Time range">
            <option value="">All time</option>
            <option value="1">Last 1 hour</option>
            <option value="24">Last 24 hours</option>
            <option value="168">Last 7 days</option>
          </select>
          <form className="row grow" onSubmit={e => { e.preventDefault(); update({ q: search.trim() }) }}>
            <input className="grow" type="search" placeholder="Title, rule id, IP or hostname" value={search}
                   onChange={e => setSearch(e.target.value)} aria-label="Search" />
            <button className="btn">Search</button>
          </form>
          {params.toString() && <button className="btn btn-ghost" onClick={() => setParams(new URLSearchParams())}>Clear filters</button>}
        </div>
      </div>

      {error && <p className="error">{error}</p>}
      <div className="card table-wrap">
        <table className="table">
          <thead>
            <tr><th>Time</th><th>Severity</th><th>Alert</th><th>Device</th><th>Source IP</th><th>Source</th><th>Status</th></tr>
          </thead>
          <tbody>
            {data?.items.map(a => (
              <tr key={a.id} className="clickable" onClick={() => update({ open: String(a.id), page: String(page) })}>
                <td className="nowrap" title={fmtDate(a.timestamp)}>{ago(a.timestamp)}</td>
                <td><SeverityBadge severity={a.severity} /></td>
                <td><div className="ellipsis max-40">{a.title}</div><small className="muted">Rule {a.ruleId} · level {a.ruleLevel}</small></td>
                <td className="nowrap">{a.device?.hostname ?? '—'}</td>
                <td className="mono">{a.sourceIp ?? '—'}</td>
                <td>{a.source}</td>
                <td><AlertStatusBadge status={a.status} /></td>
              </tr>
            ))}
            {data && data.items.length === 0 && <tr><td colSpan={7} className="muted center">No alerts found</td></tr>}
            {!data && loading && <tr><td colSpan={7} className="muted center">Loading…</td></tr>}
          </tbody>
        </table>
      </div>
      {data && pages > 1 && (
        <div className="row center pager">
          <button className="btn btn-sm" disabled={page <= 0} onClick={() => update({ page: String(page - 1) })}>← Previous</button>
          <span className="muted">Page {page + 1} / {pages}</span>
          <button className="btn btn-sm" disabled={page + 1 >= pages} onClick={() => update({ page: String(page + 1) })}>Next →</button>
        </div>
      )}

      {openId && <AlertDetail id={Number(openId)} onClose={() => update({ open: null, page: String(page) })} onChanged={reload} />}
    </div>
  )
}

function AlertDetail({ id, onClose, onChanged }: { id: number; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const toast = useToast()
  const { data: a, error, reload } = useData(() => api.get<Alert>(`/api/alerts/${id}`), [id])
  const [notes, setNotes] = useState('')
  const [busy, setBusy] = useState(false)
  const canEdit = can('ADMIN', 'ANALYST')

  useEffect(() => { if (a) setNotes(a.notes ?? '') }, [a])

  async function save(status?: AlertStatus) {
    setBusy(true)
    try {
      await api.patch(`/api/alerts/${id}`, { status, notes })
      toast('ok', status ? `Alert ${label(status)}` : 'Notes saved')
      reload()
      onChanged()
    } catch (e) {
      toast('error', e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const external = a?.sourceIp && a.sourceIp !== a.device?.ipAddress ? a.sourceIp : null

  return (
    <Modal title={a ? `Alert #${a.id}` : 'Alert'} onClose={onClose} wide>
      {error && <p className="error">{error}</p>}
      {a && (
        <div className="stack">
          <div className="row wrap">
            <SeverityBadge severity={a.severity} />
            <AlertStatusBadge status={a.status} />
            <span className="muted">{fmtDate(a.timestamp)}</span>
          </div>
          <h3 className="alert-title">{a.title}</h3>
          {a.description && <p>{a.description}</p>}
          <dl className="kv">
            <dt>Device</dt><dd>{a.device ? `${a.device.hostname} (${a.device.ipAddress}, ${a.device.os})` : '—'}</dd>
            <dt>Source</dt><dd>{a.source} · rule {a.ruleId} · level {a.ruleLevel}</dd>
            <dt>Source IP</dt><dd><span className="mono">{a.sourceIp ?? '—'}</span> <IpLocation ip={a.sourceIp} /></dd>
            <dt>Destination IP</dt><dd><span className="mono">{a.destIp ?? '—'}</span> <IpLocation ip={a.destIp} /></dd>
            <dt>MITRE ATT&amp;CK</dt><dd>{a.mitreTactic ? `${a.mitreTactic} (${a.mitreTechnique})` : '—'}</dd>
            <dt>Assignee</dt><dd>{a.assignee ?? '—'}</dd>
          </dl>

          <div className="section">
            <h4>Response</h4>
            <ResponseButtons device={a.device} ip={external} alertId={a.id} onDone={() => { reload(); onChanged() }} />
          </div>

          <div className="section">
            <h4>Triage</h4>
            <label className="field">
              <span>Notes</span>
              <textarea rows={3} value={notes} onChange={e => setNotes(e.target.value)} disabled={!canEdit} maxLength={2000} />
            </label>
            {canEdit ? (
              <div className="row wrap">
                <button className="btn" disabled={busy} onClick={() => save()}>Save notes</button>
                {a.status === 'NEW' && <button className="btn" disabled={busy} onClick={() => save('ACKNOWLEDGED')}>Acknowledge</button>}
                {a.status !== 'RESOLVED' && <button className="btn btn-primary" disabled={busy} onClick={() => save('RESOLVED')}>Resolve</button>}
                {a.status !== 'FALSE_POSITIVE' && <button className="btn" disabled={busy} onClick={() => save('FALSE_POSITIVE')}>False positive</button>}
                {(a.status === 'RESOLVED' || a.status === 'FALSE_POSITIVE') && <button className="btn btn-ghost" disabled={busy} onClick={() => save('NEW')}>Reopen</button>}
              </div>
            ) : <p className="hint">The VIEWER role cannot change alerts.</p>}
          </div>
        </div>
      )}
    </Modal>
  )
}
