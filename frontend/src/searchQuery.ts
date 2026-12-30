// Helpers for editing SPL text in the UI (drill-downs from fields, values and table cells).

/** Index of the first | outside quotes, or -1. */
function firstPipe(q: string): number {
  let quoted = false
  for (let i = 0; i < q.length; i++) {
    const c = q[i]
    if (c === '\\' && quoted) { i++; continue }
    if (c === '"') quoted = !quoted
    if (c === '|' && !quoted) return i
  }
  return -1
}

export function splitBase(q: string): { base: string; rest: string } {
  const i = firstPipe(q)
  return i < 0 ? { base: q.trim(), rest: '' } : { base: q.slice(0, i).trim(), rest: q.slice(i).trim() }
}

export function quoteValue(v: string): string {
  return /^[A-Za-z0-9_.:\-/@]+$/.test(v) ? v : `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

/** Adds field=value (or NOT field=value) to the base search and drops the commands, like a Splunk drill-down. */
export function addFilter(q: string, field: string, value: string, negate = false, keepCommands = false): string {
  const { base, rest } = splitBase(q)
  const term = `${negate ? 'NOT ' : ''}${field}=${quoteValue(value)}`
  const b = base === '' || base === '*' ? term : `${base} ${term}`
  return keepCommands && rest ? `${b} ${rest}` : b
}

/** Replaces the commands after the base search. */
export function withCommands(q: string, commands: string): string {
  const { base } = splitBase(q)
  return `${base || '*'} | ${commands}`
}

export interface TimePreset { label: string; earliest: string; latest: string }

export const TIME_PRESETS: TimePreset[] = [
  { label: 'Last 15 minutes', earliest: '-15m', latest: 'now' },
  { label: 'Last 60 minutes', earliest: '-60m', latest: 'now' },
  { label: 'Last 4 hours', earliest: '-4h', latest: 'now' },
  { label: 'Last 24 hours', earliest: '-24h', latest: 'now' },
  { label: 'Today', earliest: '@d', latest: 'now' },
  { label: 'Yesterday', earliest: '-1d@d', latest: '@d' },
  { label: 'Last 7 days', earliest: '-7d', latest: 'now' },
  { label: 'Last 30 days', earliest: '-30d', latest: 'now' },
  { label: 'All time', earliest: '0', latest: 'now' },
]

export function presetLabel(earliest: string, latest: string): string {
  return TIME_PRESETS.find(p => p.earliest === earliest && p.latest === (latest || 'now'))?.label ?? `${earliest} to ${latest || 'now'}`
}

export const EXAMPLES: { title: string; query: string; earliest: string }[] = [
  { title: 'Failed logins by host and user', query: 'action=failure | stats count by host, user | sort -count', earliest: '-24h' },
  { title: 'SSH brute-force sources', query: 'sourcetype=linux_secure action=failure | stats count dc(user) as users dc(host) as hosts by src_ip | where count>20 | sort -count', earliest: '-24h' },
  { title: 'Blocked traffic over time, per firewall', query: 'index=network action=blocked | timechart count by host', earliest: '-24h' },
  { title: 'Top Suricata signatures', query: 'sourcetype=suricata | top limit=10 signature', earliest: '-7d' },
  { title: 'Windows failed logons (4625)', query: '(sourcetype=windows:security OR sourcetype=WinEventLog:Security) EventCode=4625 | table _time host user src_ip', earliest: '-7d' },
  { title: 'Wazuh findings by severity and rule', query: 'index=findings | stats count by severity, signature | sort -count', earliest: '-24h' },
  { title: 'Events per device and log type', query: 'index=wazuh | stats count by host, sourcetype | sort -count', earliest: '-24h' },
  { title: 'DNS lookups that failed (NXDOMAIN)', query: 'sourcetype=zeek:dns rcode_name=NXDOMAIN | stats count by query, src_ip | sort -count', earliest: '-7d' },
  { title: 'Web traffic volume by site', query: 'sourcetype=fortigate_traffic action=allowed | stats sum(bytes) as bytes count by dest_host | sort -bytes | head 10', earliest: '-24h' },
  { title: 'Portal alerts by severity, per day', query: 'index=alerts | timechart span=1d count by severity', earliest: '-7d' },
  { title: 'sudo commands on servers', query: 'sourcetype=linux_secure app=sudo | table _time host user command', earliest: '-24h' },
]

export const COMMAND_HELP: { cmd: string; example: string; what: string }[] = [
  { cmd: 'search terms', example: 'failed password host=ubu-* NOT user=root', what: 'Words match the raw log; field=value matches a field. AND is implicit, OR and NOT in capitals, * is a wildcard, "quotes" for phrases.' },
  { cmd: 'where', example: '| where count>20', what: 'Keeps rows that match, also after stats. Supports = != < <= > >=.' },
  { cmd: 'stats', example: '| stats count dc(user) as users avg(bytes) by host', what: 'count, dc, sum, avg, min, max, values. Optional "as name" and "by field, field".' },
  { cmd: 'timechart', example: '| timechart span=1h count by host', what: 'One function over time. Without span the bucket size follows the time range.' },
  { cmd: 'top / rare', example: '| top limit=5 src_ip', what: 'Most (or least) common values with count and percent.' },
  { cmd: 'table / fields', example: '| table _time host user', what: 'Choose columns. fields - x removes a field. * works in names (src_*).' },
  { cmd: 'sort / head / tail', example: '| sort -count | head 10', what: '- for descending. head and tail take a number (default 10).' },
  { cmd: 'dedup / rename', example: '| dedup host | rename src_ip as source', what: 'Keep the first event per value; rename a field.' },
  { cmd: 'earliest / latest', example: 'earliest=-15m action=failure', what: 'Time inside the search overrides the time picker: -15m, -24h, -7d@d, @d, now.' },
]
