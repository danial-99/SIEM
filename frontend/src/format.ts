const dtf = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short' })

export function fmtDate(iso: string | null | undefined): string {
  return iso ? dtf.format(new Date(iso)) : '—'
}

export function ago(iso: string | null | undefined): string {
  if (!iso) return '—'
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))
  if (s < 60) return 'just now'
  const m = Math.round(s / 60)
  if (m < 60) return `${m} min ago`
  const h = Math.round(m / 60)
  if (h < 48) return `${h} h ago`
  return `${Math.round(h / 24)} days ago`
}

export function label(v: string): string {
  return v.replace(/_/g, ' ').toLowerCase().replace(/^\w/, c => c.toUpperCase())
}
