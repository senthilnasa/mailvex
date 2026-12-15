import { useEffect, useRef, useState, type ReactNode } from 'react'
import { BarChart3, CloudUpload, Download, FileUp, MousePointerClick, Eye, Trash2, X, CheckCircle2, AlertTriangle, XCircle, MinusCircle } from 'lucide-react'
import { notify, confirmDialog } from './Feedback'

export interface DomainLike {
  id: string
  name: string
  type: string
  status: string
  track_opens?: boolean
  track_clicks?: boolean
}

interface Props {
  domain: DomainLike
  tenantId: string
  onDomainChange: (d: any) => void
  onDeleted: () => void
  onVerify: () => void
}

interface ImportCheck {
  type: string
  name: string
  value: string
  priority?: number
  purpose: string
  required: boolean
  status: string
  found?: string[]
  suggested_value?: string
  message?: string
}

interface PushChange {
  record: { type: string; name: string; value: string; priority?: number; purpose: string }
  action: string
  previous?: string
  message?: string
}

interface DMARCData {
  data: { id: string; org_name: string; report_id: string; date_begin: string; date_end: string; policy: string; messages: number; passed: number; failed: number }[]
  totals: Record<string, number>
  sources: { source_ip: string; messages: number; passed: number; failed: number }[]
  report_address: string
}

const DNS_PROVIDERS: Record<string, { name: string; help: ReactNode; tokenUrl: string }> = {
  cloudflare: {
    name: 'Cloudflare',
    tokenUrl: 'https://dash.cloudflare.com/profile/api-tokens',
    help: (
      <>
        Create one under My Profile → API Tokens with <b>Zone · Zone · Read</b> and <b>Zone · DNS · Edit</b> for this zone.
      </>
    ),
  },
  digitalocean: {
    name: 'DigitalOcean',
    tokenUrl: 'https://cloud.digitalocean.com/account/api/tokens',
    help: (
      <>
        Create a personal access token under API → Tokens with <b>read</b> and <b>write</b> access to <b>Domains</b>.
      </>
    ),
  },
}

const purposeLabel: Record<string, string> = {
  ownership: 'Ownership',
  spf: 'SPF',
  dkim: 'DKIM',
  dmarc: 'DMARC',
  bounce_mx: 'Bounce MX',
  bounce_spf: 'Bounce SPF',
  tracking: 'Tracking',
}

const pill = (tone: 'green' | 'amber' | 'red' | 'slate' | 'sky') =>
  ({
    green: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20',
    amber: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20',
    red: 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20',
    slate: 'bg-slate-500/10 text-slate-600 dark:text-slate-400 border-slate-500/20',
    sky: 'bg-sky-500/10 text-sky-600 dark:text-sky-400 border-sky-500/20',
  })[tone]

async function errorText(res: Response, fallback: string) {
  try {
    const d = await res.json()
    return d.error?.message || fallback
  } catch {
    return fallback
  }
}

function Toggle({ checked, disabled, onChange, label, hint, icon: Icon }: { checked: boolean; disabled?: boolean; onChange: (v: boolean) => void; label: string; hint: string; icon: any }) {
  return (
    <label className="flex items-start gap-3 cursor-pointer select-none">
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={`relative mt-0.5 inline-flex h-5 w-9 flex-shrink-0 rounded-full transition-colors disabled:opacity-50 ${checked ? 'bg-sky-500' : 'bg-slate-300 dark:bg-slate-700'}`}
      >
        <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-transform ${checked ? 'translate-x-4' : 'translate-x-0.5'}`} />
      </button>
      <span>
        <span className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
          <Icon className="w-3.5 h-3.5 text-sky-500" /> {label}
        </span>
        <span className="block text-[11px] text-slate-500 dark:text-slate-400">{hint}</span>
      </span>
    </label>
  )
}

export function DomainDNSTools({ domain, tenantId, onDomainChange, onDeleted, onVerify }: Props) {
  const headers = { 'X-Tenant-ID': tenantId }
  const [savingTracking, setSavingTracking] = useState(false)

  const [importOpen, setImportOpen] = useState(false)
  const [importText, setImportText] = useState('')
  const [importing, setImporting] = useState(false)
  const [importResult, setImportResult] = useState<{ checks: ImportCheck[]; records_parsed: number; ready: boolean } | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const [pushOpen, setPushOpen] = useState(false)
  const [cfToken, setCfToken] = useState('')
  const [provider, setProvider] = useState<keyof typeof DNS_PROVIDERS>('cloudflare')
  const providerInfo = DNS_PROVIDERS[provider]
  const [pushing, setPushing] = useState(false)
  const [plan, setPlan] = useState<{ zone_name: string; changes: PushChange[]; dry_run: boolean; errors: number } | null>(null)

  const isLocal = domain.type === 'local'

  const [dmarcOpen, setDmarcOpen] = useState(false)
  const [dmarc, setDmarc] = useState<DMARCData | null>(null)
  const [dmarcLoading, setDmarcLoading] = useState(false)

  useEffect(() => {
    if (!dmarcOpen) return
    let cancelled = false
    setDmarcLoading(true)
    fetch(`/v1/domains/${domain.id}/dmarc-reports?limit=200`, { headers })
      .then(async (res) => {
        if (!res.ok) throw new Error(await errorText(res, 'Could not load DMARC reports'))
        return res.json()
      })
      .then((d) => { if (!cancelled) setDmarc(d) })
      .catch((e) => { if (!cancelled) notify.error(e.message) })
      .finally(() => { if (!cancelled) setDmarcLoading(false) })
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dmarcOpen, domain.id, tenantId])

  const saveTracking = async (patch: { track_opens?: boolean; track_clicks?: boolean }) => {
    setSavingTracking(true)
    try {
      const res = await fetch(`/v1/domains/${domain.id}`, {
        method: 'PATCH',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      })
      if (!res.ok) throw new Error(await errorText(res, 'Could not save tracking settings'))
      const d = await res.json()
      onDomainChange(d.domain)
      notify.success('Tracking settings saved.')
    } catch (e: any) {
      notify.error(e.message)
    } finally {
      setSavingTracking(false)
    }
  }

  const download = async (format: 'bind' | 'csv' | 'json') => {
    try {
      const res = await fetch(`/v1/domains/${domain.id}/dns/export?format=${format}`, { headers })
      if (!res.ok) throw new Error(await errorText(res, 'Export failed'))
      const blob = await res.blob()
      const cd = res.headers.get('Content-Disposition') || ''
      const name = /filename="([^"]+)"/.exec(cd)?.[1] || `${domain.name}.${format === 'bind' ? 'zone.txt' : format}`
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = name
      document.body.appendChild(a)
      a.click()
      a.remove()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (e: any) {
      notify.error(e.message)
    }
  }

  const runImport = async () => {
    if (!importText.trim()) {
      notify.warning('Paste a zone export or choose a file first.')
      return
    }
    setImporting(true)
    try {
      const res = await fetch(`/v1/domains/${domain.id}/dns/import`, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: importText }),
      })
      if (!res.ok) throw new Error(await errorText(res, 'Could not read that file'))
      const d = await res.json()
      setImportResult(d)
      const missing = (d.checks as ImportCheck[]).filter((c) => c.status !== 'present').length
      if (missing === 0) notify.success('Every record Mailvex needs is in this zone.')
      else notify.info(`${missing} record${missing === 1 ? '' : 's'} to add or change.`, `Checked ${d.records_parsed} records`)
    } catch (e: any) {
      notify.error(e.message)
    } finally {
      setImporting(false)
    }
  }

  const onFile = async (f: File | undefined) => {
    if (!f) return
    if (f.size > 2 * 1024 * 1024) {
      notify.error('That file is larger than 2 MB.')
      return
    }
    setImportText(await f.text())
    setImportResult(null)
  }

  const push = async (dryRun: boolean) => {
    if (!cfToken.trim()) {
      notify.warning(`Enter a ${providerInfo.name} API token.`)
      return
    }
    setPushing(true)
    try {
      const res = await fetch(`/v1/domains/${domain.id}/dns/push`, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider, api_token: cfToken.trim(), dry_run: dryRun }),
      })
      if (!res.ok) throw new Error(await errorText(res, `${providerInfo.name} request failed`))
      const d = await res.json()
      setPlan(d)
      if (!dryRun) {
        const changed = (d.changes as PushChange[]).filter((c) => c.action === 'create' || c.action === 'update').length
        if (d.errors > 0) notify.warning(`${changed} record(s) published, ${d.errors} failed. See the list for details.`)
        else notify.success(`${changed} record(s) published to ${d.zone_name}. Checking DNS now…`, `${providerInfo.name} updated`)
        setCfToken('')
        onVerify()
      }
    } catch (e: any) {
      notify.error(e.message)
    } finally {
      setPushing(false)
    }
  }

  const removeDomain = async () => {
    const ok = await confirmDialog({
      title: `Delete ${domain.name}?`,
      message: 'Its DKIM keys and DNS records are removed, and mail can no longer be sent from it. DNS records at your provider are left alone.',
      confirmLabel: 'Delete domain',
      danger: true,
    })
    if (!ok) return
    try {
      const res = await fetch(`/v1/domains/${domain.id}`, { method: 'DELETE', headers })
      if (!res.ok) throw new Error(await errorText(res, 'Could not delete the domain'))
      notify.success(`${domain.name} deleted.`)
      onDeleted()
    } catch (e: any) {
      notify.error(e.message)
    }
  }

  const checkTone = (s: string) => (s === 'present' ? 'green' : s === 'missing' ? 'slate' : s === 'mismatch' ? 'amber' : 'red')
  const actionTone = (a: string) => (a === 'create' ? 'sky' : a === 'update' ? 'amber' : a === 'unchanged' ? 'green' : a === 'error' ? 'red' : 'slate')
  const actionIcon = (a: string) => (a === 'unchanged' ? CheckCircle2 : a === 'error' ? XCircle : a === 'skipped' ? MinusCircle : AlertTriangle)

  return (
    <div className="space-y-4">
      {/* Tracking defaults */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 p-4 rounded-xl bg-slate-50/80 dark:bg-slate-950/60 border border-slate-200/60 dark:border-slate-800/80">
        <Toggle
          icon={Eye}
          label="Track opens"
          hint="Adds an invisible pixel to HTML mail. Applies to SMTP mail and API sends that leave track_opens out."
          checked={!!domain.track_opens}
          disabled={savingTracking}
          onChange={(v) => saveTracking({ track_opens: v })}
        />
        <Toggle
          icon={MousePointerClick}
          label="Track clicks"
          hint="Routes links through Mailvex to record clicks. Applies to SMTP mail and API sends that leave track_clicks out."
          checked={!!domain.track_clicks}
          disabled={savingTracking}
          onChange={(v) => saveTracking({ track_clicks: v })}
        />
      </div>

      {/* DNS tools */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400 mr-1">DNS records</span>
        <button onClick={() => download('bind')} className="btn-secondary text-xs px-3 py-1.5" title="Zone file for Cloudflare, Route 53, DigitalOcean and most DNS panels">
          <Download className="w-3.5 h-3.5" /> <span>Zone file</span>
        </button>
        <button onClick={() => download('csv')} className="btn-secondary text-xs px-3 py-1.5">
          <Download className="w-3.5 h-3.5" /> <span>CSV</span>
        </button>
        <button onClick={() => download('json')} className="btn-secondary text-xs px-3 py-1.5">
          <Download className="w-3.5 h-3.5" /> <span>JSON</span>
        </button>
        <button onClick={() => { setImportOpen((o) => !o); setImportResult(null) }} className="btn-secondary text-xs px-3 py-1.5" title="Check an export of your current zone against what Mailvex needs">
          <FileUp className="w-3.5 h-3.5" /> <span>Import &amp; check</span>
        </button>
        {!isLocal && (
          <button onClick={() => { setPushOpen(true); setPlan(null) }} className="btn-gradient text-xs px-3 py-1.5 inline-flex items-center gap-1.5">
            <CloudUpload className="w-3.5 h-3.5" /> <span>Publish to DNS provider</span>
          </button>
        )}
        {!isLocal && (
          <button onClick={() => setDmarcOpen((o) => !o)} className="btn-secondary text-xs px-3 py-1.5" title="Aggregate reports mailbox providers sent about this domain's mail">
            <BarChart3 className="w-3.5 h-3.5" /> <span>DMARC reports</span>
          </button>
        )}
        <button onClick={removeDomain} className="ml-auto text-xs px-3 py-1.5 rounded-xl border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 inline-flex items-center gap-1.5 transition-colors">
          <Trash2 className="w-3.5 h-3.5" /> <span>Delete domain</span>
        </button>
      </div>

      {/* DMARC aggregate reports */}
      {dmarcOpen && (
        <div className="p-4 rounded-xl border border-slate-200/60 dark:border-slate-800/80 bg-slate-50/80 dark:bg-slate-950/60 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <p className="text-xs text-slate-600 dark:text-slate-300">
              Mailbox providers (Google, Microsoft, Yahoo…) send a daily summary of the mail they received claiming to be from <b>{domain.name}</b>, and whether it passed DKIM or SPF.
              {dmarc?.report_address && <> They arrive at <code className="text-sky-600 dark:text-sky-400">{dmarc.report_address}</code> through the DMARC record.</>}
            </p>
            <button onClick={() => setDmarcOpen(false)} aria-label="Close" className="text-slate-400 hover:text-slate-600 dark:hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
          {dmarcLoading && !dmarc && <p className="text-xs text-slate-500">Loading…</p>}
          {dmarc && dmarc.data.length === 0 && (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No reports yet. Providers send them about once a day once the DMARC record is published and mail has gone out.
            </p>
          )}
          {dmarc && dmarc.data.length > 0 && (
            <>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
                {[
                  { label: 'Reports', value: dmarc.totals.reports ?? 0, tone: 'text-slate-900 dark:text-white' },
                  { label: 'Messages', value: dmarc.totals.messages ?? 0, tone: 'text-slate-900 dark:text-white' },
                  {
                    label: 'Passed DMARC',
                    value: dmarc.totals.messages ? `${Math.round(((dmarc.totals.passed ?? 0) / dmarc.totals.messages) * 1000) / 10}%` : '—',
                    tone: 'text-emerald-600 dark:text-emerald-400',
                  },
                  { label: 'Failed', value: dmarc.totals.failed ?? 0, tone: (dmarc.totals.failed ?? 0) > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-slate-900 dark:text-white' },
                ].map((t) => (
                  <div key={t.label} className="p-3 rounded-lg bg-white/70 dark:bg-slate-900/60 border border-slate-200/60 dark:border-slate-800">
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">{t.label}</p>
                    <p className={`text-lg font-bold tabular-nums ${t.tone}`}>{t.value}</p>
                  </div>
                ))}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <caption className="text-left text-[11px] font-semibold text-slate-500 pb-1">Sending sources</caption>
                  <thead>
                    <tr className="text-left text-[11px] text-slate-500">
                      <th className="py-1 pr-3 font-semibold">Source IP</th>
                      <th className="py-1 pr-3 font-semibold text-right">Messages</th>
                      <th className="py-1 pr-3 font-semibold text-right">Passed</th>
                      <th className="py-1 font-semibold text-right">Failed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {dmarc.sources.slice(0, 20).map((src) => (
                      <tr key={src.source_ip} className="border-t border-slate-200/60 dark:border-slate-800">
                        <td className="py-1 pr-3 font-mono">{src.source_ip}</td>
                        <td className="py-1 pr-3 text-right tabular-nums">{src.messages}</td>
                        <td className="py-1 pr-3 text-right tabular-nums text-emerald-600 dark:text-emerald-400">{src.passed}</td>
                        <td className={`py-1 text-right tabular-nums ${src.failed > 0 ? 'text-rose-600 dark:text-rose-400 font-semibold' : ''}`}>{src.failed}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  A source that fails is either a service sending as {domain.name} without DKIM/SPF set up, or someone spoofing it.
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <caption className="text-left text-[11px] font-semibold text-slate-500 pb-1">Recent reports</caption>
                  <thead>
                    <tr className="text-left text-[11px] text-slate-500">
                      <th className="py-1 pr-3 font-semibold">Reporter</th>
                      <th className="py-1 pr-3 font-semibold">Period</th>
                      <th className="py-1 pr-3 font-semibold">Policy</th>
                      <th className="py-1 pr-3 font-semibold text-right">Messages</th>
                      <th className="py-1 font-semibold text-right">Failed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {dmarc.data.slice(0, 30).map((r) => (
                      <tr key={r.id} className="border-t border-slate-200/60 dark:border-slate-800">
                        <td className="py-1 pr-3">{r.org_name || '—'}</td>
                        <td className="py-1 pr-3 whitespace-nowrap">{new Date(r.date_begin).toLocaleDateString()} – {new Date(r.date_end).toLocaleDateString()}</td>
                        <td className="py-1 pr-3">p={r.policy || '?'}</td>
                        <td className="py-1 pr-3 text-right tabular-nums">{r.messages}</td>
                        <td className={`py-1 text-right tabular-nums ${r.failed > 0 ? 'text-rose-600 dark:text-rose-400 font-semibold' : ''}`}>{r.failed}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {/* Import & check */}
      {importOpen && (
        <div className="p-4 rounded-xl border border-sky-500/20 bg-sky-500/5 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <p className="text-xs text-slate-600 dark:text-slate-300">
              Export your zone from your DNS provider (BIND zone file, CSV or JSON) and Mailvex tells you which records are already there and exactly what to add or change, without waiting for DNS to propagate.
            </p>
            <button onClick={() => setImportOpen(false)} aria-label="Close" className="text-slate-400 hover:text-slate-600 dark:hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            <input ref={fileRef} type="file" accept=".txt,.zone,.db,.csv,.json,text/plain,text/csv,application/json" className="hidden" onChange={(e) => onFile(e.target.files?.[0])} />
            <button onClick={() => fileRef.current?.click()} className="btn-secondary text-xs px-3 py-1.5">
              <FileUp className="w-3.5 h-3.5" /> <span>Choose file…</span>
            </button>
            <button onClick={runImport} disabled={importing} className="btn-gradient text-xs px-4 py-1.5 disabled:opacity-50">
              {importing ? 'Checking…' : 'Check records'}
            </button>
          </div>
          <textarea
            value={importText}
            onChange={(e) => { setImportText(e.target.value); setImportResult(null) }}
            rows={5}
            placeholder={'…or paste it here, e.g.\nexample.com.  3600  IN  TXT  "v=spf1 include:_spf.google.com ~all"'}
            className="w-full font-mono bg-white/70 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-700 rounded-xl px-3 py-2 text-[11px] text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
          />
          {importResult && (
            <div className="space-y-2">
              <p className={`text-xs font-semibold ${importResult.ready ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}`}>
                {importResult.ready ? 'The required records are in place: verification will pass once DNS serves this zone.' : 'Some required records are missing or different.'}
              </p>
              {importResult.checks.map((c, i) => (
                <div key={i} className="p-3 rounded-lg bg-white/70 dark:bg-slate-900/60 border border-slate-200/60 dark:border-slate-800 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${pill(checkTone(c.status) as any)}`}>{c.status}</span>
                    <span className="text-[11px] font-mono font-semibold text-slate-500">{c.type}</span>
                    <code className="text-xs text-sky-600 dark:text-sky-400 font-mono">{c.name}</code>
                    <span className="text-[11px] text-slate-400">{purposeLabel[c.purpose] || c.purpose}{c.required ? ' · required' : ''}</span>
                  </div>
                  {c.message && <p className="text-[11px] text-slate-500 dark:text-slate-400">{c.message}</p>}
                  {c.status !== 'present' && (
                    <div className="flex items-start gap-2">
                      <code className="flex-1 text-[11px] font-mono break-all text-slate-700 dark:text-slate-300 bg-slate-100/80 dark:bg-slate-950/60 rounded px-2 py-1">
                        {c.type === 'MX' ? `${c.priority ?? 10} ${c.value}` : c.suggested_value || c.value}
                      </code>
                      <button
                        onClick={() => { navigator.clipboard.writeText(c.suggested_value || c.value); notify.success('Value copied to clipboard.') }}
                        className="btn-secondary text-[11px] px-2 py-1"
                      >
                        Copy
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Publish to a DNS provider */}
      {pushOpen && (
        <div
          className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-sm"
          onMouseDown={(e) => { if (e.target === e.currentTarget && !pushing) setPushOpen(false) }}
          onKeyDown={(e) => { if (e.key === 'Escape' && !pushing) setPushOpen(false) }}
        >
          <div role="dialog" aria-modal="true" aria-labelledby="cf-title" className="w-full max-w-2xl max-h-[90vh] overflow-y-auto bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 id="cf-title" className="text-base font-bold text-slate-900 dark:text-white flex items-center gap-2">
                  <CloudUpload className="w-5 h-5 text-orange-500" /> Publish DNS records to {providerInfo.name}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Mailvex adds the records for <b>{domain.name}</b> to its {providerInfo.name} zone. An existing SPF record gets Mailvex added to it, an existing DMARC policy is kept, and nothing is deleted.
                </p>
              </div>
              <button onClick={() => !pushing && setPushOpen(false)} aria-label="Close" className="text-slate-400 hover:text-slate-600 dark:hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-1.5">
              <span className="block text-xs font-semibold text-slate-700 dark:text-slate-300">DNS provider</span>
              <div role="radiogroup" aria-label="DNS provider" className="flex flex-wrap gap-2">
                {(Object.keys(DNS_PROVIDERS) as (keyof typeof DNS_PROVIDERS)[]).map((id) => (
                  <button
                    key={id}
                    type="button"
                    role="radio"
                    aria-checked={provider === id}
                    disabled={pushing}
                    onClick={() => { setProvider(id); setPlan(null); setCfToken('') }}
                    className={`text-xs px-3 py-1.5 rounded-xl border transition-colors ${provider === id ? 'border-sky-500 bg-sky-500/10 text-sky-700 dark:text-sky-300 font-semibold' : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'}`}
                  >
                    {DNS_PROVIDERS[id].name}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="cf-token" className="block text-xs font-semibold text-slate-700 dark:text-slate-300">API token</label>
              <input
                id="cf-token"
                type="password"
                autoComplete="off"
                value={cfToken}
                onChange={(e) => { setCfToken(e.target.value); setPlan(null) }}
                placeholder={`${providerInfo.name} API token`}
                className="w-full bg-white/60 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded-xl px-3 py-2 text-xs text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {providerInfo.help}{' '}
                <a href={providerInfo.tokenUrl} target="_blank" rel="noreferrer" className="text-sky-600 dark:text-sky-400 underline">Open token page</a>. It is used for this request only and never stored.
              </p>
            </div>

            {plan && (
              <div className="space-y-2">
                <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  {plan.dry_run ? 'Preview' : 'Result'} for zone <code className="text-sky-600 dark:text-sky-400">{plan.zone_name}</code>
                </p>
                {plan.changes.map((c, i) => {
                  const Icon = actionIcon(c.action)
                  return (
                    <div key={i} className="flex items-start gap-3 p-2.5 rounded-lg bg-slate-50/80 dark:bg-slate-950/60 border border-slate-200/60 dark:border-slate-800">
                      <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border flex items-center gap-1 ${pill(actionTone(c.action) as any)}`}>
                        <Icon className="w-3 h-3" /> {c.action}
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="text-xs">
                          <span className="font-mono text-[11px] text-slate-500 mr-1.5">{c.record.type}</span>
                          <code className="text-sky-600 dark:text-sky-400">{c.record.name}</code>
                          <span className="text-[11px] text-slate-400 ml-1.5">{purposeLabel[c.record.purpose] || c.record.purpose}</span>
                        </p>
                        {(c.action === 'create' || c.action === 'update') && (
                          <p className="text-[11px] font-mono break-all text-slate-600 dark:text-slate-300">
                            {c.record.type === 'MX' ? `${c.record.priority} ` : ''}{c.record.value}
                          </p>
                        )}
                        {c.previous && c.action === 'update' && <p className="text-[11px] font-mono break-all text-slate-400 line-through">{c.previous}</p>}
                        {c.message && <p className="text-[11px] text-slate-500 dark:text-slate-400">{c.message}</p>}
                      </div>
                    </div>
                  )
                })}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <button onClick={() => setPushOpen(false)} disabled={pushing} className="btn-secondary text-xs px-4 py-2">
                {plan && !plan.dry_run ? 'Close' : 'Cancel'}
              </button>
              <button onClick={() => push(true)} disabled={pushing || !cfToken.trim()} className="btn-secondary text-xs px-4 py-2 disabled:opacity-50">
                {pushing ? 'Working…' : 'Preview changes'}
              </button>
              <button onClick={() => push(false)} disabled={pushing || !cfToken.trim()} className="btn-gradient text-xs px-4 py-2 disabled:opacity-50">
                {pushing ? 'Publishing…' : 'Publish records'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
