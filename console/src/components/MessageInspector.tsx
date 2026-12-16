import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Copy,
  Eye,
  FileText,
  Image as ImageIcon,
  Mail,
  MousePointerClick,
  Paperclip,
  RefreshCw,
  Send,
  ShieldOff,
  X,
  XCircle,
} from 'lucide-react'
import { ExportMenu } from './ExportMenu'
import { notify } from './Feedback'

export interface InspectableMessage {
  id: string
  from_address: string
  subject: string
  status: string
  environment?: string
  stream_id?: string
  created_at: string
}

interface Props {
  message: InspectableMessage
  tenantId: string
  onClose: () => void
  onRetry: (id: string) => void
  onCancel: (id: string) => void
}

interface Recipient {
  id: string
  address: string
  type: string
  status: string
  attempts: number
  last_smtp_code?: string
  last_response?: string
  delivered_at?: string
  bounced_at?: string
  next_attempt_at?: string
  suppressed_reason?: string
}

interface MessageEvent {
  id: string
  type: string
  data?: string
  recipient_id?: string
  occurred_at: string
}

interface BodyData {
  body: string
  html: string
  text: string
  headers: { name: string; value: string }[]
  attachments: { filename: string; content_type: string; size: number; inline: boolean }[]
  masked: boolean
  size: number
  source: string
}

type Tone = 'green' | 'red' | 'amber' | 'sky' | 'slate' | 'violet'

const toneClass: Record<Tone, string> = {
  green: 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25',
  red: 'bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/25',
  amber: 'bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/25',
  sky: 'bg-sky-500/10 text-sky-700 dark:text-sky-400 border-sky-500/25',
  slate: 'bg-slate-500/10 text-slate-600 dark:text-slate-400 border-slate-500/25',
  violet: 'bg-violet-500/10 text-violet-700 dark:text-violet-400 border-violet-500/25',
}

const dotClass: Record<Tone, string> = {
  green: 'bg-emerald-500',
  red: 'bg-rose-500',
  amber: 'bg-amber-500',
  sky: 'bg-sky-500',
  slate: 'bg-slate-400',
  violet: 'bg-violet-500',
}

function statusTone(status: string): Tone {
  const s = (status || '').toLowerCase()
  if (s === 'delivered' || s === 'sent') return 'green'
  if (s === 'bounced' || s === 'failed' || s === 'complained' || s === 'rejected') return 'red'
  if (s === 'deferred' || s === 'partially_delivered' || s === 'retrying') return 'amber'
  if (s === 'suppressed' || s === 'cancelled' || s === 'expired') return 'slate'
  return 'sky' // queued, submitted, sending, accepted
}

function eventTone(type: string): Tone {
  const t = type.toLowerCase()
  if (t.includes('delivered') || t.includes('sent')) return 'green'
  if (t.includes('bounce') || t.includes('fail') || t.includes('complain') || t.includes('reject')) return 'red'
  if (t.includes('defer') || t.includes('retry') || t.includes('delay')) return 'amber'
  if (t.includes('open') || t.includes('click')) return 'violet'
  if (t.includes('suppress') || t.includes('unsubscribe') || t.includes('cancel')) return 'slate'
  return 'sky'
}

function eventIcon(type: string) {
  const t = type.toLowerCase()
  if (t.includes('delivered')) return CheckCircle2
  if (t.includes('bounce') || t.includes('fail') || t.includes('reject')) return XCircle
  if (t.includes('complain')) return AlertTriangle
  if (t.includes('defer') || t.includes('retry')) return Clock
  if (t.includes('open')) return Eye
  if (t.includes('click')) return MousePointerClick
  if (t.includes('suppress') || t.includes('unsubscribe') || t.includes('cancel')) return ShieldOff
  return Send
}

function label(s: string) {
  const t = (s || '').replace(/_/g, ' ')
  return t.charAt(0).toUpperCase() + t.slice(1)
}

const sourceLabel: Record<string, string> = { api: 'API', smtp: 'SMTP', system: 'System', inbound_reply: 'Inbound reply' }

function humanize(type: string) {
  const last = type.includes('.') ? type.slice(type.lastIndexOf('.') + 1) : type
  const s = last.replace(/[_-]+/g, ' ').trim()
  return s.charAt(0).toUpperCase() + s.slice(1)
}

function formatDateTime(v?: string) {
  if (!v) return '—'
  const d = new Date(v)
  if (isNaN(d.getTime()) || d.getFullYear() < 2000) return '—'
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' })
}

function formatBytes(n?: number) {
  if (!n) return '—'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

function parseEventData(data?: string): { key: string; value: string }[] | string | null {
  if (!data) return null
  try {
    const obj = JSON.parse(data)
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      return Object.entries(obj)
        .filter(([, v]) => v !== null && v !== undefined && v !== '')
        .map(([k, v]) => ({ key: k.replace(/_/g, ' '), value: typeof v === 'object' ? JSON.stringify(v) : String(v) }))
    }
  } catch {
    /* plain text */
  }
  return data
}

function copy(text: string, what: string) {
  navigator.clipboard.writeText(text).then(
    () => notify.success(`${what} copied.`),
    () => notify.error('Could not copy to the clipboard.'),
  )
}

function Pill({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${toneClass[tone]}`}>{children}</span>
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-slate-100 break-words">{children}</dd>
    </div>
  )
}

const tabs = [
  { id: 'preview', label: 'Preview' },
  { id: 'text', label: 'Plain text' },
  { id: 'headers', label: 'Headers' },
  { id: 'source', label: 'Source' },
] as const
type TabId = (typeof tabs)[number]['id']

export function MessageInspector({ message, tenantId, onClose, onRetry, onCancel }: Props) {
  const [detail, setDetail] = useState<any>(null)
  const [recipients, setRecipients] = useState<Recipient[]>([])
  const [events, setEvents] = useState<MessageEvent[]>([])
  const [body, setBody] = useState<BodyData | null>(null)
  const [bodyError, setBodyError] = useState('')
  const [loading, setLoading] = useState(true)
  const [tab, setTab] = useState<TabId>('preview')
  const [remoteImages, setRemoteImages] = useState(false)

  useEffect(() => {
    let cancelled = false
    const headers = { 'X-Tenant-ID': tenantId }
    setLoading(true)
    setBody(null)
    setBodyError('')
    const get = async (path: string) => {
      const res = await fetch(path, { headers })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(data.error?.message || `Request failed (${res.status})`)
      return data
    }
    Promise.allSettled([
      get(`/v1/messages/${message.id}`),
      get(`/v1/messages/${message.id}/events`),
      get(`/v1/messages/${message.id}/body`),
    ]).then(([m, e, b]) => {
      if (cancelled) return
      if (m.status === 'fulfilled') {
        setDetail(m.value.message || null)
        setRecipients(m.value.recipients || [])
      } else notify.error(m.reason.message, 'Could not load the message')
      if (e.status === 'fulfilled') setEvents(e.value.data || [])
      if (b.status === 'fulfilled') {
        const data = b.value as BodyData
        setBody(data)
        if (!data.html) setTab(data.text ? 'text' : 'source')
      } else setBodyError(b.reason.message)
      setLoading(false)
    })
    return () => {
      cancelled = true
    }
  }, [message.id, tenantId])

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    const prev = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      window.removeEventListener('keydown', onKey)
      document.body.style.overflow = prev
    }
  }, [onClose])

  const msg = { ...message, ...(detail || {}) }
  const status: string = msg.status || 'unknown'
  const canAct = status !== 'delivered' && status !== 'cancelled'

  const sortedEvents = useMemo(
    () => [...events].sort((a, b) => new Date(a.occurred_at).getTime() - new Date(b.occurred_at).getTime()),
    [events],
  )
  const recipientById = useMemo(() => Object.fromEntries(recipients.map((r) => [r.id, r.address])), [recipients])
  const counts = useMemo(() => {
    const c: Record<string, number> = {}
    for (const r of recipients) c[r.status] = (c[r.status] || 0) + 1
    return c
  }, [recipients])

  // The preview runs no scripts (empty sandbox) and, unless asked, loads no remote content: a
  // remote image can tell the sender the message was looked at.
  const previewDoc = useMemo(() => {
    if (!body?.html) return ''
    const csp = `default-src 'none'; style-src 'unsafe-inline' ${remoteImages ? 'https: http:' : ''}; img-src data: ${remoteImages ? 'https: http:' : ''}; font-src data: ${remoteImages ? 'https: http:' : ''}`
    return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><base target="_blank"><style>body{margin:0;padding:16px;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#0f172a;background:#fff;word-wrap:break-word}img{max-width:100%;height:auto}</style></head><body>${body.html}</body></html>`
  }, [body?.html, remoteImages])
  const hasRemoteImages = !!body?.html && /<img[^>]+src=["']?https?:/i.test(body.html)

  const exportRows = [
    { section: 'Message', field: 'Message ID', value: msg.id, timestamp: msg.created_at },
    { section: 'Message', field: 'From', value: msg.from_name ? `${msg.from_name} <${msg.from_address}>` : msg.from_address, timestamp: msg.created_at },
    { section: 'Message', field: 'Subject', value: msg.subject, timestamp: msg.created_at },
    { section: 'Message', field: 'Status', value: status, timestamp: msg.created_at },
    ...recipients.map((r) => ({
      section: 'Recipient',
      field: `${(r.type || 'to').toUpperCase()}: ${r.address}`,
      value: `Status: ${r.status} | Attempts: ${r.attempts}${r.last_response ? ` | ${r.last_smtp_code || ''} ${r.last_response}` : ''}`,
      timestamp: r.delivered_at || r.bounced_at || msg.created_at,
    })),
    ...sortedEvents.map((e) => ({ section: 'Event', field: e.type, value: e.data || '', timestamp: e.occurred_at })),
  ]

  return (
    <div
      className="fixed inset-0 z-50 flex items-start sm:items-center justify-center p-2 sm:p-4 bg-slate-950/60 backdrop-blur-sm"
      style={{ animation: 'fadeIn 120ms ease-out' }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="inspector-title"
        className="w-full max-w-6xl max-h-[96vh] sm:max-h-[92vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl overflow-hidden"
      >
        {/* Header */}
        <div className="flex flex-col gap-3 px-5 py-4 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/40">
          <div className="flex items-start gap-3">
            <div className="hidden sm:flex w-10 h-10 shrink-0 items-center justify-center rounded-xl bg-sky-500/10 text-sky-600 dark:text-sky-400">
              <Mail className="w-5 h-5" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">Message inspector</p>
              <h3 id="inspector-title" className="text-base sm:text-lg font-bold text-slate-900 dark:text-white leading-snug break-words line-clamp-2">
                {msg.subject || <span className="italic text-slate-400">(no subject)</span>}
              </h3>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                <Pill tone={statusTone(status)}>{label(status)}</Pill>
                <button
                  onClick={() => copy(msg.id, 'Message ID')}
                  className="inline-flex items-center gap-1 font-mono text-[11px] px-1.5 py-0.5 rounded-md hover:bg-slate-200/70 dark:hover:bg-slate-800 transition-colors"
                  title="Copy message ID"
                >
                  {msg.id}
                  <Copy className="w-3 h-3" />
                </button>
                <span className="hidden sm:inline">·</span>
                <span>{formatDateTime(msg.created_at)}</span>
              </div>
            </div>
            <button onClick={onClose} aria-label="Close inspector" className="shrink-0 p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-200/70 dark:hover:text-white dark:hover:bg-slate-800 transition-colors">
              <X className="w-5 h-5" />
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {canAct && (
              <>
                <button onClick={() => onRetry(msg.id)} className="btn-secondary text-xs px-3 py-1.5" title="Queue delivery again for recipients not yet delivered">
                  <RefreshCw className="w-3.5 h-3.5 text-sky-500" /> Retry delivery
                </button>
                <button onClick={() => onCancel(msg.id)} className="btn-secondary text-xs px-3 py-1.5 text-rose-600 dark:text-rose-400" title="Stop delivery to recipients not yet reached">
                  <Ban className="w-3.5 h-3.5" /> Cancel
                </button>
              </>
            )}
            <ExportMenu
              filename={`message-${msg.id}`}
              sheetTitle="Message"
              label="Export"
              size="sm"
              columns={[
                { header: 'Section', key: 'section' },
                { header: 'Field', key: 'field' },
                { header: 'Value', key: 'value' },
                { header: 'Timestamp', key: 'timestamp' },
              ]}
              data={exportRows}
            />
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-4 sm:p-5 space-y-5">
          {/* Summary */}
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-4 rounded-xl bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
            <Field label="From">
              {msg.from_name && <span className="block">{msg.from_name}</span>}
              <span className={`block font-mono ${msg.from_name ? 'text-xs font-normal text-slate-600 dark:text-slate-300' : 'text-[13px]'}`}>{msg.from_address}</span>
            </Field>
            <Field label="Recipients">
              {recipients.length || '—'}
              {recipients.length > 0 && (
                <span className="flex flex-wrap gap-1 mt-1">
                  {Object.entries(counts).map(([s, n]) => (
                    <Pill key={s} tone={statusTone(s)}>
                      {n} {s.replace(/_/g, ' ')}
                    </Pill>
                  ))}
                </span>
              )}
            </Field>
            <Field label="Sent">
              <span className="block text-[13px]">{formatDateTime(msg.sent_at || msg.queued_at || msg.created_at)}</span>
              {msg.completed_at && <span className="block text-xs font-normal text-slate-500">Completed {formatDateTime(msg.completed_at)}</span>}
            </Field>
            <Field label="Details">
              <span className="flex flex-wrap gap-1">
                {msg.source && <Pill tone="slate">via {sourceLabel[msg.source] || msg.source}</Pill>}
                {msg.environment && <Pill tone={msg.environment === 'live' ? 'green' : 'amber'}>{label(msg.environment)}</Pill>}
                {msg.track_opens && <Pill tone="violet">opens tracked</Pill>}
                {msg.track_clicks && <Pill tone="violet">clicks tracked</Pill>}
                {(msg.tags || []).map((t: string) => (
                  <Pill key={t} tone="sky">#{t}</Pill>
                ))}
              </span>
              <span className="block mt-1 text-xs font-normal text-slate-500">{formatBytes(msg.size_bytes || body?.size)}</span>
            </Field>
          </dl>

          <div className="grid grid-cols-1 lg:grid-cols-5 gap-5">
            {/* Content */}
            <section className="lg:col-span-3 min-w-0 flex flex-col rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden">
              <div className="flex items-center justify-between gap-2 px-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                <div role="tablist" aria-label="Message content" className="flex min-w-0 overflow-x-auto">
                  {tabs.map((t) => (
                    <button
                      key={t.id}
                      role="tab"
                      aria-selected={tab === t.id}
                      onClick={() => setTab(t.id)}
                      className={`px-3 py-2.5 text-xs font-semibold border-b-2 -mb-px whitespace-nowrap transition-colors ${
                        tab === t.id ? 'border-sky-500 text-sky-700 dark:text-sky-400' : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
                {tab === 'preview' && hasRemoteImages && (
                  <button onClick={() => setRemoteImages((v) => !v)} title={remoteImages ? 'Block remote images' : 'Load remote images (the sender may learn the message was viewed)'} className="shrink-0 inline-flex items-center gap-1 text-[11px] font-semibold text-sky-600 dark:text-sky-400 hover:underline">
                    <ImageIcon className="w-3.5 h-3.5" /> <span className="hidden sm:inline">{remoteImages ? 'Block images' : 'Load images'}</span>
                  </button>
                )}
              </div>

              <div className="flex-1 min-h-[24rem] bg-white dark:bg-slate-900">
                {loading && !body ? (
                  <div className="p-4 space-y-2 animate-pulse">
                    <div className="h-3 w-2/3 rounded bg-slate-200 dark:bg-slate-800" />
                    <div className="h-3 w-1/2 rounded bg-slate-200 dark:bg-slate-800" />
                    <div className="h-3 w-5/6 rounded bg-slate-200 dark:bg-slate-800" />
                  </div>
                ) : bodyError ? (
                  <p className="p-4 text-sm text-slate-500 dark:text-slate-400">{bodyError}</p>
                ) : body?.masked ? (
                  <p className="p-4 text-sm text-slate-500 dark:text-slate-400">{body.text}</p>
                ) : tab === 'preview' ? (
                  body?.html ? (
                    <iframe sandbox="" srcDoc={previewDoc} title="Message preview" className="w-full h-[32rem] bg-white block" />
                  ) : (
                    <p className="p-4 text-sm text-slate-500 dark:text-slate-400">This message has no HTML part. See <button className="text-sky-600 dark:text-sky-400 underline" onClick={() => setTab('text')}>Plain text</button>.</p>
                  )
                ) : tab === 'text' ? (
                  body?.text ? (
                    <pre className="p-4 text-[13px] leading-relaxed whitespace-pre-wrap break-words font-sans text-slate-800 dark:text-slate-200 max-h-[32rem] overflow-auto">{body.text}</pre>
                  ) : (
                    <p className="p-4 text-sm text-slate-500 dark:text-slate-400">This message has no plain-text part.</p>
                  )
                ) : tab === 'headers' ? (
                  body?.headers?.length ? (
                    <dl className="divide-y divide-slate-100 dark:divide-slate-800 max-h-[32rem] overflow-auto">
                      {body.headers.map((h, i) => (
                        <div key={i} className="grid grid-cols-1 sm:grid-cols-[10rem_1fr] gap-1 sm:gap-3 px-4 py-2">
                          <dt className="text-xs font-semibold text-slate-500 dark:text-slate-400 break-words">{h.name}</dt>
                          <dd className="text-xs font-mono text-slate-800 dark:text-slate-200 break-all">{h.value}</dd>
                        </div>
                      ))}
                    </dl>
                  ) : (
                    <p className="p-4 text-sm text-slate-500 dark:text-slate-400">No headers stored for this message.</p>
                  )
                ) : body?.body ? (
                  <div className="relative">
                    <button onClick={() => copy(body.body, 'Message source')} className="absolute top-2 right-3 btn-secondary text-[11px] px-2 py-1">
                      <Copy className="w-3 h-3" /> Copy
                    </button>
                    <pre className="p-4 pr-20 text-[11px] leading-relaxed font-mono whitespace-pre-wrap break-all text-slate-700 dark:text-slate-300 max-h-[32rem] overflow-auto">{body.body}</pre>
                  </div>
                ) : (
                  <p className="p-4 text-sm text-slate-500 dark:text-slate-400">The content of this message is no longer stored (retention) or was never kept.</p>
                )}
              </div>

              {!!body?.attachments?.length && (
                <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Attachments ({body.attachments.length})</p>
                  <ul className="flex flex-wrap gap-2">
                    {body.attachments.map((a, i) => (
                      <li key={i} className="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs">
                        {a.content_type.startsWith('image/') ? <ImageIcon className="w-3.5 h-3.5 text-slate-400" /> : a.content_type.includes('text') ? <FileText className="w-3.5 h-3.5 text-slate-400" /> : <Paperclip className="w-3.5 h-3.5 text-slate-400" />}
                        <span className="font-medium text-slate-800 dark:text-slate-200 max-w-[14rem] truncate">{a.filename || '(unnamed)'}</span>
                        <span className="text-slate-400">{formatBytes(a.size)}</span>
                        {a.inline && <span className="text-[10px] text-slate-400">inline</span>}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>

            {/* Recipients and timeline */}
            <div className="lg:col-span-2 min-w-0 space-y-5">
              <section>
                <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Recipients</h4>
                {recipients.length === 0 ? (
                  <p className="text-sm text-slate-500 dark:text-slate-400">{loading ? 'Loading…' : 'No recipients.'}</p>
                ) : (
                  <ul className="space-y-2 max-h-[20rem] overflow-y-auto pr-1">
                    {recipients.map((r) => (
                      <li key={r.id} className="p-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <p className="text-sm font-mono text-slate-900 dark:text-slate-100 break-all">{r.address}</p>
                            <p className="text-[11px] text-slate-500 mt-0.5">
                              <span className="uppercase font-semibold">{r.type || 'to'}</span> · {r.attempts} attempt{r.attempts === 1 ? '' : 's'}
                              {r.delivered_at && <> · delivered {formatDateTime(r.delivered_at)}</>}
                              {r.bounced_at && <> · bounced {formatDateTime(r.bounced_at)}</>}
                              {!r.delivered_at && !r.bounced_at && r.next_attempt_at && <> · next try {formatDateTime(r.next_attempt_at)}</>}
                            </p>
                          </div>
                          <Pill tone={statusTone(r.status)}>{label(r.status)}</Pill>
                        </div>
                        {(r.last_response || r.suppressed_reason) && (
                          <p className="mt-2 text-[11px] font-mono leading-relaxed text-slate-600 dark:text-slate-300 bg-slate-50 dark:bg-slate-950/60 rounded-lg px-2 py-1.5 break-words">
                            {r.last_smtp_code && <span className="font-semibold mr-1">{r.last_smtp_code}</span>}
                            {r.last_response || r.suppressed_reason}
                          </p>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section>
                <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Timeline</h4>
                {sortedEvents.length === 0 ? (
                  <p className="text-sm text-slate-500 dark:text-slate-400">{loading ? 'Loading…' : 'No events yet.'}</p>
                ) : (
                  <ol className="relative ml-2 border-l border-slate-200 dark:border-slate-800 space-y-4">
                    {sortedEvents.map((e) => {
                      const tone = eventTone(e.type)
                      const Icon = eventIcon(e.type)
                      const data = parseEventData(e.data)
                      const who = e.recipient_id ? recipientById[e.recipient_id] : ''
                      return (
                        <li key={e.id} className="ml-4">
                          <span className={`absolute -left-[9px] mt-0.5 flex w-[18px] h-[18px] items-center justify-center rounded-full ring-4 ring-white dark:ring-slate-900 ${dotClass[tone]}`}>
                            <Icon className="w-2.5 h-2.5 text-white" />
                          </span>
                          <div className="flex flex-wrap items-baseline justify-between gap-x-2">
                            <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{humanize(e.type)}</p>
                            <time className="text-[11px] text-slate-500 tabular-nums" dateTime={e.occurred_at}>
                              {formatDateTime(e.occurred_at)}
                            </time>
                          </div>
                          {who && <p className="text-[11px] font-mono text-slate-500 break-all">{who}</p>}
                          {data && typeof data === 'string' && <p className="mt-1 text-xs text-slate-600 dark:text-slate-300 break-words">{data}</p>}
                          {data && typeof data !== 'string' && data.length > 0 && (
                            <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-2 gap-y-0.5 text-[11px]">
                              {data.map((d) => (
                                <div key={d.key} className="contents">
                                  <dt className="text-slate-500">{d.key}</dt>
                                  <dd className="font-mono text-slate-700 dark:text-slate-300 break-all">{d.value}</dd>
                                </div>
                              ))}
                            </dl>
                          )}
                        </li>
                      )
                    })}
                  </ol>
                )}
              </section>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
