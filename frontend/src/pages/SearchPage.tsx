import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { useData } from '../hooks'
import { Modal } from '../components/Modal'
import { useToast } from '../components/Toast'
import type { FieldSummary, SavedSearch, SearchResponse, SearchRow, SearchValue } from '../types'
import { COMMAND_HELP, EXAMPLES, TIME_PRESETS, addFilter, presetLabel, withCommands } from '../searchQuery'

const PAGE = 50
const SELECTED_FIELDS = ['host', 'source', 'sourcetype']
const SERIES_COLORS = ['#3b82f6', '#f97316', '#22c55e', '#eab308', '#a855f7', '#ef4444', '#14b8a6', '#ec4899', '#84cc16', '#06b6d4', '#94a3b8']

const fmtEventTime = new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
const fmtShort = new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/

function show(v: SearchValue | undefined): string {
  if (v === null || v === undefined) return ''
  if (Array.isArray(v)) return v.map(show).join(', ')
  if (typeof v === 'number') return Number.isInteger(v) ? v.toLocaleString('en-US') : v.toLocaleString('en-US', { maximumFractionDigits: 2 })
  if (typeof v === 'string' && ISO_RE.test(v)) return fmtEventTime.format(new Date(v))
  return String(v)
}

type Tab = 'events' | 'stats' | 'viz'

export function SearchPage() {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const earliest = params.get('earliest') ?? '-24h'
  const latest = params.get('latest') ?? 'now'

  const [draft, setDraft] = useState(q)
  const [draftEarliest, setDraftEarliest] = useState(earliest)
  const [draftLatest, setDraftLatest] = useState(latest)
  const [result, setResult] = useState<SearchResponse | null>(null)
  const [events, setEvents] = useState<SearchRow[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [tab, setTab] = useState<Tab>('events')
  const [saving, setSaving] = useState(false)
  const [showHelp, setShowHelp] = useState(false)
  const reqId = useRef(0)
  const { data: saved, reload: reloadSaved } = useData(() => api.get<SavedSearch[]>('/api/search/saved'), [])

  // Keep the box in step with the URL (back/forward, links from other pages).
  useEffect(() => { setDraft(q); setDraftEarliest(earliest); setDraftLatest(latest) }, [q, earliest, latest])

  useEffect(() => {
    if (!q.trim()) { setResult(null); setEvents([]); setError(null); return }
    const id = ++reqId.current
    setLoading(true)
    setError(null)
    api.post<SearchResponse>('/api/search', { query: q, earliest, latest, offset: 0, limit: PAGE })
      .then(r => {
        if (id !== reqId.current) return
        setResult(r)
        setEvents(r.events)
        setTab(t => r.mode === 'results' ? (t === 'viz' ? 'viz' : 'stats') : 'events')
      })
      .catch(e => { if (id === reqId.current) { setError(e instanceof Error ? e.message : String(e)); setResult(null) } })
      .finally(() => { if (id === reqId.current) setLoading(false) })
  }, [q, earliest, latest])

  const run = useCallback((query: string, e = draftEarliest, l = draftLatest) => {
    const next = new URLSearchParams()
    next.set('q', query.trim())
    next.set('earliest', e)
    next.set('latest', l)
    setParams(next)
  }, [draftEarliest, draftLatest, setParams])

  const submit = (ev?: FormEvent) => { ev?.preventDefault(); if (draft.trim()) run(draft) }
  const onKey = (ev: KeyboardEvent<HTMLTextAreaElement>) => {
    if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); submit() }
  }

  const loadMore = async () => {
    if (!result) return
    try {
      const r = await api.post<SearchResponse>('/api/search', { query: q, earliest, latest, offset: events.length, limit: PAGE })
      setEvents(prev => [...prev, ...r.events])
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  const drill = (field: string, value: string, negate = false) => run(addFilter(q, field, value, negate), earliest, latest)
  const presetValue = TIME_PRESETS.find(p => p.earliest === draftEarliest && p.latest === draftLatest)?.label ?? 'custom'

  return (
    <div className="page search-page">
      <header className="page-head">
        <h1>Search</h1>
        <div className="row">
          <SavedMenu saved={saved ?? []} onPick={s => run(s.query, s.earliest || '-24h', s.latest || 'now')} onChange={reloadSaved} />
          <button className="btn btn-sm" onClick={() => setShowHelp(h => !h)}>{showHelp ? 'Hide help' : 'Search help'}</button>
        </div>
      </header>

      <form className="search-bar card" onSubmit={submit}>
        <textarea
          className="spl mono"
          value={draft}
          rows={Math.min(6, Math.max(1, draft.split('\n').length))}
          onChange={e => setDraft(e.target.value)}
          onKeyDown={onKey}
          placeholder='index=wazuh action=failure | stats count by host'
          spellCheck={false}
          aria-label="Search"
          autoFocus
        />
        <select
          value={presetValue}
          aria-label="Time range"
          onChange={e => {
            const p = TIME_PRESETS.find(x => x.label === e.target.value)
            if (!p) return
            setDraftEarliest(p.earliest)
            setDraftLatest(p.latest)
            if (q.trim()) run(draft.trim() || q, p.earliest, p.latest)
          }}
        >
          {TIME_PRESETS.map(p => <option key={p.label}>{p.label}</option>)}
          {presetValue === 'custom' && <option value="custom">{presetLabel(draftEarliest, draftLatest)}</option>}
        </select>
        <button className="btn btn-primary" type="submit" disabled={!draft.trim() || loading}>{loading ? 'Searching…' : 'Search'}</button>
      </form>

      {showHelp && <HelpCard onExample={(query, e) => run(query, e, 'now')} />}

      {error && <p className="error card">{error}</p>}

      {!q.trim() && !showHelp && <StartCard onExample={(query, e) => { setDraftEarliest(e); setDraftLatest('now'); run(query, e, 'now') }} />}

      {result && (
        <>
          <div className="search-meta">
            <span>
              <strong>{result.matched.toLocaleString('en-US')}</strong> events
              <span className="muted"> ({fmtShort.format(new Date(result.earliest))} to {fmtShort.format(new Date(result.latest))})</span>
            </span>
            <span className="muted">{result.sources.join(' + ') || 'no source'} · {result.tookMs} ms</span>
            <span className="grow" />
            <button className="btn btn-sm" onClick={() => setSaving(true)}>Save as…</button>
          </div>
          {result.warnings.map(w => <p key={w} className="warn-box">{w}</p>)}

          <Timeline data={result.timeline} span={result.spanSeconds} />

          <div className="tabs" role="tablist">
            <button role="tab" aria-selected={tab === 'events'} className={tab === 'events' ? 'on' : ''} onClick={() => setTab('events')}
              disabled={result.mode === 'results'}>Events{result.mode === 'events' ? ` (${result.eventCount.toLocaleString('en-US')})` : ''}</button>
            <button role="tab" aria-selected={tab === 'stats'} className={tab === 'stats' ? 'on' : ''} onClick={() => setTab('stats')}
              disabled={result.mode === 'events'}>Statistics{result.mode === 'results' ? ` (${result.rowCount.toLocaleString('en-US')})` : ''}</button>
            <button role="tab" aria-selected={tab === 'viz'} className={tab === 'viz' ? 'on' : ''} onClick={() => setTab('viz')}
              disabled={result.mode === 'events'}>Visualization</button>
          </div>

          {result.mode === 'events' && tab === 'events' && (
            <div className="events-layout">
              <FieldsSidebar fields={result.fields} total={result.eventCount}
                onValue={drill}
                onTop={f => run(withCommands(q, `top limit=20 ${f}`), earliest, latest)}
                onTimechart={f => run(withCommands(q, `timechart count by ${f}`), earliest, latest)}
                onStats={f => run(withCommands(q, `stats count min(${f}) max(${f}) avg(${f})`), earliest, latest)} />
              <div className="events card table-wrap">
                {events.length === 0 && <p className="muted pad">No events match. Try a longer time range or fewer terms.</p>}
                {events.map((e, i) => <EventRow key={i} event={e} onValue={drill} />)}
                {events.length < result.eventCount && (
                  <div className="row center pad">
                    <button className="btn btn-sm" onClick={loadMore}>
                      Show {Math.min(PAGE, result.eventCount - events.length)} more of {(result.eventCount - events.length).toLocaleString('en-US')}
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {result.mode === 'results' && tab === 'stats' && <ResultsTable result={result} onCell={drill} />}
          {result.mode === 'results' && tab === 'viz' && <Visualization result={result} />}
        </>
      )}

      {saving && result && (
        <SaveDialog query={q} earliest={earliest} latest={latest} onClose={() => setSaving(false)} onSaved={() => { setSaving(false); reloadSaved() }} />
      )}
    </div>
  )
}

// ------------------------------------------------------------------ timeline

function Timeline({ data, span }: { data: { time: string; count: number }[]; span: number }) {
  const max = Math.max(1, ...data.map(d => d.count))
  if (data.length === 0) return null
  const labelEvery = Math.max(1, Math.ceil(data.length / 8))
  const fmt = span >= 86400
    ? new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short' })
    : new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' })
  return (
    <div className="timeline card" role="img" aria-label="Events over time">
      <div className="tl-bars">
        {data.map(d => (
          <div key={d.time} className="tl-col" title={`${fmtEventTime.format(new Date(d.time))}: ${d.count.toLocaleString('en-US')} events`}>
            <div className="tl-bar" style={{ height: `${(d.count / max) * 100}%` }} />
          </div>
        ))}
      </div>
      <div className="tl-axis">
        {data.map((d, i) => <span key={d.time}>{i % labelEvery === 0 ? fmt.format(new Date(d.time)) : ''}</span>)}
      </div>
      <span className="tl-max muted">{max.toLocaleString('en-US')}</span>
    </div>
  )
}

// ------------------------------------------------------------------ fields sidebar

function FieldsSidebar({ fields, total, onValue, onTop, onTimechart, onStats }: {
  fields: FieldSummary[]
  total: number
  onValue: (field: string, value: string, negate?: boolean) => void
  onTop: (field: string) => void
  onTimechart: (field: string) => void
  onStats: (field: string) => void
}) {
  const [open, setOpen] = useState<string | null>(null)
  const selected = fields.filter(f => SELECTED_FIELDS.includes(f.name))
  // "Interesting" fields, as in Splunk: present in at least 20% of events.
  const interesting = fields.filter(f => !SELECTED_FIELDS.includes(f.name) && f.count >= total * 0.2)
  const other = fields.filter(f => !SELECTED_FIELDS.includes(f.name) && f.count < total * 0.2)

  const item = (f: FieldSummary) => (
    <li key={f.name}>
      <button className={`field-btn ${open === f.name ? 'on' : ''}`} onClick={() => setOpen(o => o === f.name ? null : f.name)}>
        <span className="field-type">{f.numeric ? '#' : 'a'}</span>
        <span className="ellipsis grow">{f.name}</span>
        <span className="muted num">{f.distinctCapped ? '500+' : f.distinct}</span>
      </button>
      {open === f.name && (
        <div className="field-pop">
          <p className="hint">{f.count.toLocaleString('en-US')} of {total.toLocaleString('en-US')} events · {f.distinctCapped ? '500+' : f.distinct} values</p>
          <div className="row wrap">
            <button className="btn btn-sm" onClick={() => onTop(f.name)}>Top values</button>
            <button className="btn btn-sm" onClick={() => onTimechart(f.name)}>Over time</button>
            {f.numeric && <button className="btn btn-sm" onClick={() => onStats(f.name)}>Stats</button>}
          </div>
          <ul className="value-list">
            {f.top.map(v => (
              <li key={v.value}>
                <button className="link-btn ellipsis" title={`Add ${f.name}=${v.value} to the search`} onClick={() => onValue(f.name, v.value)}>{v.value || '(empty)'}</button>
                <button className="link-btn muted" title={`Exclude ${f.name}=${v.value}`} onClick={() => onValue(f.name, v.value, true)}>≠</button>
                <span className="num muted">{v.count.toLocaleString('en-US')}</span>
                <span className="pct-bar"><i style={{ width: `${(v.count / Math.max(1, f.count)) * 100}%` }} /></span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </li>
  )

  return (
    <aside className="fields card">
      {selected.length > 0 && <><h4>Selected fields</h4><ul className="field-list">{selected.map(item)}</ul></>}
      {interesting.length > 0 && <><h4>Interesting fields</h4><ul className="field-list">{interesting.map(item)}</ul></>}
      {other.length > 0 && (
        <details>
          <summary>{other.length} more fields</summary>
          <ul className="field-list">{other.map(item)}</ul>
        </details>
      )}
    </aside>
  )
}

// ------------------------------------------------------------------ events

function EventRow({ event, onValue }: { event: SearchRow; onValue: (field: string, value: string, negate?: boolean) => void }) {
  const [open, setOpen] = useState(false)
  const time = typeof event._time === 'string' ? event._time : null
  const fields = Object.entries(event).filter(([k]) => k !== '_raw' && k !== '_time')
  return (
    <div className="event">
      <button className="icon-btn event-toggle" onClick={() => setOpen(o => !o)} aria-expanded={open} aria-label={open ? 'Collapse event' : 'Expand event'}>
        {open ? '▾' : '▸'}
      </button>
      <div className="event-time mono">{time ? fmtEventTime.format(new Date(time)) : ''}</div>
      <div className="event-body">
        <div className="raw mono">{show(event._raw)}</div>
        <div className="event-fields">
          {SELECTED_FIELDS.filter(f => event[f] !== undefined).map(f => (
            <button key={f} className="kvchip" onClick={() => onValue(f, show(event[f]))} title="Add to search">
              <span className="muted">{f} =</span> {show(event[f])}
            </button>
          ))}
        </div>
        {open && (
          <table className="table event-table">
            <tbody>
              {fields.map(([k, v]) => (
                <tr key={k}>
                  <td className="muted mono">{k}</td>
                  <td className="mono break">
                    {Array.isArray(v)
                      ? v.map((x, i) => <button key={i} className="link-btn" onClick={() => onValue(k, show(x))}>{show(x)}</button>)
                      : <button className="link-btn" onClick={() => onValue(k, String(v ?? ''))}>{show(v)}</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

// ------------------------------------------------------------------ statistics

const AGG_COLUMN = /^(count|percent|dc|sum|avg|min|max|values)(\(.*\))?$/

function ResultsTable({ result, onCell }: { result: SearchResponse; onCell: (field: string, value: string) => void }) {
  const [sort, setSort] = useState<{ col: string; desc: boolean } | null>(null)
  const rows = useMemo(() => {
    if (!sort) return result.rows
    const out = [...result.rows]
    out.sort((a, b) => {
      const x = a[sort.col], y = b[sort.col]
      const r = typeof x === 'number' && typeof y === 'number' ? x - y : show(x).localeCompare(show(y))
      return sort.desc ? -r : r
    })
    return out
  }, [result.rows, sort])
  if (result.rows.length === 0) return <p className="muted card">No results.</p>
  // Columns from "by" clauses can be drilled into; computed columns cannot.
  const drillable = (c: string) => c !== '_time' && c !== 'OTHER' && !AGG_COLUMN.test(c) && !result.columns.includes('_time')
  return (
    <div className="card table-wrap results">
      <table className="table">
        <thead>
          <tr>
            {result.columns.map(c => (
              <th key={c}>
                <button className="th-btn" onClick={() => setSort(s => ({ col: c, desc: s?.col === c ? !s.desc : true }))}>
                  {c}{sort?.col === c ? (sort.desc ? ' ▼' : ' ▲') : ''}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {result.columns.map(c => {
                const v = r[c]
                const numeric = typeof v === 'number'
                return (
                  <td key={c} className={numeric ? 'num' : ''}>
                    {drillable(c) && v !== null && v !== undefined && !Array.isArray(v)
                      ? <button className="link-btn" onClick={() => onCell(c, String(v))} title={`Show events where ${c}=${v}`}>{show(v)}</button>
                      : show(v)}
                  </td>
                )
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ------------------------------------------------------------------ visualization

function Visualization({ result }: { result: SearchResponse }) {
  const cols = result.columns
  if (cols[0] === '_time') {
    const series = cols.slice(1)
    const totals = result.rows.map(r => series.reduce((s, k) => s + (typeof r[k] === 'number' ? (r[k] as number) : 0), 0))
    const max = Math.max(1, ...totals)
    const labelEvery = Math.max(1, Math.ceil(result.rows.length / 10))
    return (
      <div className="card">
        <div className="viz-bars" role="img" aria-label="Chart over time">
          {result.rows.map((r, i) => (
            <div key={i} className="viz-col" title={`${show(r._time)}\n${series.map(s => `${s}: ${show(r[s]) || 0}`).join('\n')}`}>
              <div className="viz-stack" style={{ height: `${(totals[i] / max) * 100}%` }}>
                {series.map((s, si) => {
                  const v = typeof r[s] === 'number' ? (r[s] as number) : 0
                  return v > 0 ? <div key={s} style={{ flexGrow: v, background: SERIES_COLORS[si % SERIES_COLORS.length] }} /> : null
                })}
              </div>
            </div>
          ))}
        </div>
        <div className="tl-axis">
          {result.rows.map((r, i) => <span key={i}>{i % labelEvery === 0 && typeof r._time === 'string' ? fmtShort.format(new Date(r._time)) : ''}</span>)}
        </div>
        <div className="legend">
          {series.map((s, si) => <span key={s}><i style={{ background: SERIES_COLORS[si % SERIES_COLORS.length] }} />{s}</span>)}
        </div>
      </div>
    )
  }
  const valueCol = cols.find(c => result.rows.some(r => typeof r[c] === 'number'))
  const labelCols = cols.filter(c => c !== valueCol && !AGG_COLUMN.test(c))
  if (!valueCol) return <p className="muted card">Nothing to chart: add a count or another number, for example | stats count by host.</p>
  const rows = result.rows.slice(0, 30)
  const max = Math.max(1, ...rows.map(r => (typeof r[valueCol] === 'number' ? (r[valueCol] as number) : 0)))
  return (
    <div className="card">
      <h2>{valueCol}{labelCols.length ? ` by ${labelCols.join(', ')}` : ''}</h2>
      <ul className="rank viz-rank">
        {rows.map((r, i) => {
          const v = typeof r[valueCol] === 'number' ? (r[valueCol] as number) : 0
          return (
            <li key={i}>
              <span className="ellipsis" title={labelCols.map(c => show(r[c])).join(' · ')}>{labelCols.map(c => show(r[c])).join(' · ') || valueCol}</span>
              <span className="rank-bar"><i style={{ width: `${(v / max) * 100}%` }} /></span>
              <span className="num">{show(v)}</span>
            </li>
          )
        })}
      </ul>
      {result.rows.length > rows.length && <p className="hint">Showing the first {rows.length} of {result.rows.length} rows.</p>}
    </div>
  )
}

// ------------------------------------------------------------------ saved searches

function SavedMenu({ saved, onPick, onChange }: { saved: SavedSearch[]; onPick: (s: SavedSearch) => void; onChange: () => void }) {
  const [open, setOpen] = useState(false)
  const { can } = useAuth()
  const toast = useToast()
  const remove = async (s: SavedSearch) => {
    if (!window.confirm(`Delete the saved search "${s.name}"?`)) return
    try {
      await api.del(`/api/search/saved/${s.id}`)
      toast('ok', `Deleted "${s.name}"`)
      onChange()
    } catch (e) {
      toast('error', e instanceof Error ? e.message : String(e))
    }
  }
  return (
    <div className="menu-wrap">
      <button className="btn btn-sm" onClick={() => setOpen(o => !o)} aria-expanded={open}>Saved searches ({saved.length})</button>
      {open && (
        <div className="menu card">
          {saved.length === 0 && <p className="muted">Nothing saved yet. Run a search, then "Save as…".</p>}
          <ul className="list">
            {saved.map(s => (
              <li key={s.id} className="saved-item">
                <button className="link-btn saved-name" onClick={() => { setOpen(false); onPick(s) }}>
                  <strong>{s.name}</strong>
                  <span className="mono muted ellipsis">{s.query}</span>
                  <span className="hint">{s.mine ? 'You' : s.owner}{s.shared ? ' · shared' : ' · private'} · {presetLabel(s.earliest || '-24h', s.latest || 'now')}</span>
                </button>
                {(s.mine || can('ADMIN')) && <button className="icon-btn" onClick={() => remove(s)} aria-label={`Delete ${s.name}`}>🗑</button>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

function SaveDialog({ query, earliest, latest, onClose, onSaved }: {
  query: string; earliest: string; latest: string; onClose: () => void; onSaved: () => void
}) {
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [shared, setShared] = useState(true)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const toast = useToast()
  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setErr(null)
    try {
      await api.post('/api/search/saved', { name, query, earliest, latest, shared, description: description || null })
      toast('ok', `Saved "${name}"`)
      onSaved()
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Modal title="Save search" onClose={onClose}>
      <form className="stack" onSubmit={save}>
        <label className="field"><span>Name</span><input value={name} onChange={e => setName(e.target.value)} maxLength={100} required autoFocus /></label>
        <label className="field"><span>Description (optional)</span><input value={description} onChange={e => setDescription(e.target.value)} maxLength={300} /></label>
        <div className="field"><span>Search</span><code className="saved-query">{query}</code></div>
        <p className="hint">Time range: {presetLabel(earliest, latest)}. Saving under a name you already used replaces it.</p>
        <label className="row"><input type="checkbox" checked={shared} onChange={e => setShared(e.target.checked)} /> Share with the security team</label>
        {err && <p className="error">{err}</p>}
        <div className="row end">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={busy || !name.trim()}>{busy ? 'Saving…' : 'Save'}</button>
        </div>
      </form>
    </Modal>
  )
}

// ------------------------------------------------------------------ start and help

function StartCard({ onExample }: { onExample: (query: string, earliest: string) => void }) {
  return (
    <div className="card stack">
      <div>
        <h2>Start searching</h2>
        <p className="hint">Type a search above, or start from one of these. Indexes: <code>wazuh</code> (device logs), <code>findings</code> (Wazuh rule matches), <code>network</code> (firewalls, Suricata, Zeek), <code>alerts</code> (portal alerts), <code>_internal</code> (Wazuh's own metrics, only when named). Public IPs get <code>src_country</code>, <code>src_city</code> and <code>src_org</code>
          (<a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">IP data by DB-IP</a>, CC BY 4.0).</p>
      </div>
      <ul className="examples">
        {EXAMPLES.map(x => (
          <li key={x.title}>
            <button className="example" onClick={() => onExample(x.query, x.earliest)}>
              <strong>{x.title}</strong>
              <code>{x.query}</code>
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}

function HelpCard({ onExample }: { onExample: (query: string, earliest: string) => void }) {
  return (
    <div className="card">
      <h2>Search language</h2>
      <p className="hint">Splunk SPL, the parts a SOC uses every day. Commands are chained with <code>|</code>. Press Enter to search, Shift+Enter for a new line.</p>
      <table className="table help-table">
        <tbody>
          {COMMAND_HELP.map(h => (
            <tr key={h.cmd}>
              <td className="nowrap"><strong>{h.cmd}</strong></td>
              <td><code>{h.example}</code><div className="hint">{h.what}</div></td>
            </tr>
          ))}
        </tbody>
      </table>
      <h4 className="section">Examples</h4>
      <ul className="examples">
        {EXAMPLES.slice(0, 4).map(x => (
          <li key={x.title}><button className="example" onClick={() => onExample(x.query, x.earliest)}><strong>{x.title}</strong><code>{x.query}</code></button></li>
        ))}
      </ul>
    </div>
  )
}
