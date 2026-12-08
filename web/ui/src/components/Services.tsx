import { ArrowDown, ArrowLeft, ChevronRight, FileText, Play, RefreshCw, Square } from 'lucide-react'
import { rem } from '../lib/scale'
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import * as api from '../lib/api'
import { formatBytes, formatDateTime, num, type Tone } from '../lib/format'
import { classifyLogLine, type LogLine } from '../lib/logs'
import type { DecoderList, LogInfo, ServiceInfo } from '../lib/types'
import { Banner, Button, cx, Modal, Pill, SectionLabel, Spinner } from './ui'

const TAIL_BYTES = 200_000

function ServiceCard({ service: s, busy, onToggle }: { service: ServiceInfo; busy: boolean; onToggle: () => void }) {
  // Only http(s): the gateway's string becomes an href in this page.
  const link = s.url && /^https?:\/\//i.test(s.url)
  return (
    <div className="px-3.5 py-3 space-y-2 rounded-lg border border-edge-card bg-raised">
      <div className="flex items-center gap-2.5">
        <span aria-hidden className="w-2 h-2 rounded-full shrink-0" style={{ background: s.running ? 'var(--green)' : 'var(--dim)' }} />
        <span className="text-13 font-semibold text-ink truncate">{s.label || s.name}</span>
        <Pill size="sm" tone={s.running ? 'green' : 'grey'}>{s.running ? 'running' : 'stopped'}</Pill>
        <span className="flex-1" />
        {s.url && (link ? <a href={s.url} target="_blank" rel="noreferrer" className="min-w-0 truncate font-mono text-11 text-blue-fg hover:underline">{s.url}</a> : <span className="min-w-0 truncate font-mono text-11 text-blue-fg">{s.url}</span>)}
        {s.running
          ? <Button size="sm" variant="stop" disabled={busy} icon={<Square size={rem(9)} fill="currentColor" />} onClick={onToggle}>Stop</Button>
          : <Button size="sm" disabled={busy} icon={<Play size={rem(10)} className="text-green-fg" fill="currentColor" />} onClick={onToggle}>Start</Button>}
      </div>
      {/* In full, and loudest while stopped: this is what Start is about to do. */}
      {s.detail && (s.running
        ? <p className="pl-4.5 text-12 text-muted">{s.detail}</p>
        : <Banner tone="amber">{s.detail}</Banner>)}
    </div>
  )
}

export function DecoderStatus({ data, error, busy, onRefresh, onReload, onRestart }: {
  data: DecoderList | null; error: string; busy: boolean
  onRefresh: () => void; onReload: () => void; onRestart: () => void
}) {
  const [confirmRestart, setConfirmRestart] = useState(false)
  return (
    <section aria-label="Decoders" className="space-y-2.5">
      <div className="flex items-center gap-2 flex-wrap">
        <SectionLabel>Decoders</SectionLabel>
        {data && <Pill size="sm" tone={data.running ? 'green' : 'grey'}>{data.running ? 'running' : 'stopped'}</Pill>}
        <span className="flex-1" />
        <Button size="sm" disabled={busy} onClick={onRefresh}>Refresh</Button>
        <Button size="sm" disabled={busy} onClick={onReload}>Reload</Button>
        <Button size="sm" disabled={busy} onClick={() => setConfirmRestart(true)}>Restart</Button>
      </div>
      {error && <Banner>{error}{data && ' Last loaded decoder state is shown.'}</Banner>}
      {busy && <div role="status" className="flex items-center gap-2 text-12 text-muted"><Spinner />Loading decoder state…</div>}
      {confirmRestart && <div className="space-y-2 rounded-lg border border-edge-card bg-raised p-3">
        <p className="text-12 text-body">Restart the decoder host? Active decoder connections will fail. The prepared environment stays the same; dependencies are not synced.</p>
        <div className="flex gap-2">
          <Button size="sm" variant="stop" disabled={busy} onClick={() => { setConfirmRestart(false); onRestart() }}>Restart host</Button>
          <Button size="sm" disabled={busy} onClick={() => setConfirmRestart(false)}>Cancel</Button>
        </div>
      </div>}
      {data && <div className="space-y-3 rounded-lg border border-edge-card bg-raised px-3.5 py-3">
        {data.status && <p className="text-12 text-body break-words">{data.status}</p>}
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-12">
          <dt className="text-muted">Runtime</dt><dd className="font-mono break-all text-ink">{data.runtimeId || '—'}</dd>
          <dt className="text-muted">Generation</dt><dd className="font-mono break-all text-ink">{data.generation || '—'}</dd>
        </dl>
        {(data.decoders ?? []).length === 0 ? <p className="text-12 text-muted">No custom decoders loaded.</p> : <ul className="space-y-3">
          {data.decoders!.map((d) => <li key={`${d.name}-${d.transport ?? 'DECODER_TRANSPORT_TCP'}`} className="space-y-0.5 text-12">
            <div className="flex gap-2 items-baseline flex-wrap"><span className="font-semibold text-ink">{d.name || 'Unnamed decoder'}</span><span className="text-muted">{(d.transport ?? 'DECODER_TRANSPORT_TCP').replace('DECODER_TRANSPORT_', '')}</span></div>
            <p className="text-muted break-all">Source: {d.source || '—'}</p>
            {!!d.wsFrames?.length && <p className="text-muted">WS frames: {d.wsFrames.join(', ')}</p>}
            {!!d.match?.length && <details><summary className="text-muted cursor-pointer">Match rules</summary><pre className="mt-1 whitespace-pre-wrap break-all text-11 text-body">{JSON.stringify(d.match, null, 2)}</pre></details>}
          </li>)}
        </ul>}
        {!!data.diagnostics?.length && <div className="space-y-2">
          <SectionLabel>Discovery diagnostics</SectionLabel>
          {data.diagnostics.map((d, i) => <div key={i} className="text-12 space-y-0.5">
            <p className="text-body break-all">{[d.name, d.source].filter(Boolean).join(' · ') || 'Unknown source'}</p>
            <p className="text-red-fg whitespace-pre-wrap break-words">{d.error || 'Unknown discovery error'}</p>
          </div>)}
        </div>}
      </div>}
      <p className="text-12 text-muted">Reload adds new decoder registrations. Changed modules need a restart. Package changes require an explicit CLI sync.</p>
    </section>
  )
}

function DecoderSection() {
  const [data, setData] = useState<DecoderList | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)
  useEffect(() => {
    let active = true
    api.listDecoders().then((result) => { if (active) setData(result) }, (e: Error) => { if (active) setError(e.message) })
      .finally(() => { if (active) setBusy(false) })
    return () => { active = false }
  }, [])
  const load = async (action: 'refresh' | 'reload' | 'restart') => {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      setData(await (action === 'refresh' ? api.listDecoders() : api.reloadDecoders({ restart: action === 'restart' })))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return <DecoderStatus data={data} error={error} busy={busy} onRefresh={() => void load('refresh')} onReload={() => void load('reload')} onRestart={() => void load('restart')} />
}

const LINE_TONE: Partial<Record<Tone, string>> = { red: 'text-red-fg', amber: 'text-amber-fg', blue: 'text-blue-fg', grey: 'text-faint' }

function Line({ line }: { line: LogLine }) {
  if (line.run) return <div className="font-bold text-green-fg">{line.message}</div>
  return (
    <div className={cx('whitespace-pre-wrap break-all', line.tone ? LINE_TONE[line.tone] : 'text-body')}>
      {line.time && <span className="mr-2.5 text-dim">{line.time}</span>}{line.message}
    </div>
  )
}

function LogTail({ log, onBack, onClose }: { log: LogInfo; onBack: () => void; onClose: () => void }) {
  const [text, setText] = useState<string | null>(null)
  const [error, setError] = useState('')
  const [follow, setFollow] = useState(true)
  const end = useRef<HTMLDivElement>(null)
  const size = num(log.sizeBytes)
  const load = useCallback(async () => {
    try {
      setText(await api.getLog(log.name, TAIL_BYTES))
      setError('')
    } catch (e) {
      setError((e as Error).message)
    }
  }, [log.name])
  useEffect(() => { void load() }, [load])
  const lines = useMemo(() => {
    const all = (text ?? '').split('\n')
    if (all[all.length - 1] === '') all.pop()
    // A tail starts wherever the byte count fell, usually inside a line.
    if (size > TAIL_BYTES) all.shift()
    return all.map(classifyLogLine)
  }, [text, size])
  useLayoutEffect(() => { if (follow) end.current?.scrollIntoView({ block: 'end' }) }, [lines, follow])
  return (
    <Modal flush title={log.label || log.name} width={1360} height={840} onClose={onClose} headerExtra={<>
      <span className="font-mono text-11 text-faint">{formatBytes(size)} · last {TAIL_BYTES / 1000} KB</span>
      <span className="flex-1" />
      <Button size="sm" variant={follow ? 'active' : 'default'} aria-pressed={follow} icon={<ArrowDown size={rem(12)} />} onClick={() => setFollow(!follow)}>Follow</Button>
      <Button size="sm" icon={<RefreshCw size={rem(12)} />} onClick={() => void load()}>Refresh</Button>
      <Button size="sm" variant="ghost" icon={<ArrowLeft size={rem(12)} />} onClick={onBack}>Services &amp; logs</Button>
    </>}>
      {error && <div className="p-3"><Banner>{error}</Banner></div>}
      <div className="flex-1 min-h-0 overflow-auto px-5 py-3.5 bg-well rounded-b-xl font-mono text-11 leading-5">
        {text === null && !error ? <Spinner /> : lines.length === 0 && !error ? <p className="text-faint">Empty.</p> : lines.map((l, i) => <Line key={i} line={l} />)}
        <div ref={end} />
      </div>
    </Modal>
  )
}

export function ServicesModal({ onClose }: { onClose: () => void }) {
  const [services, setServices] = useState<ServiceInfo[] | null>(null)
  const [logs, setLogs] = useState<LogInfo[] | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const [tail, setTail] = useState<LogInfo | null>(null)
  const fail = (e: Error) => setError(e.message)
  const reloadServices = useCallback(() => api.listServices().then(setServices), [])
  useEffect(() => {
    reloadServices().catch(fail)
    api.listLogs().then(setLogs, fail)
  }, [reloadServices])
  const toggle = async (s: ServiceInfo) => {
    setBusy(s.name)
    setError('')
    try {
      await (s.running ? api.stopService(s.name) : api.startService(s.name))
      await reloadServices()
    } catch (e) {
      fail(e as Error)
    } finally {
      setBusy('')
    }
  }
  if (tail) return <LogTail log={tail} onBack={() => setTail(null)} onClose={onClose} />
  return (
    <Modal title="Services & logs" width={640} onClose={onClose} bodyClassName="space-y-5.5">
      {error && <Banner onDismiss={() => setError('')}>{error}</Banner>}
      <div className="space-y-2.5">
        <SectionLabel>Services</SectionLabel>
        {services === null ? (!error && <Spinner />) : services.length === 0 ? <p className="text-12 text-muted">No services.</p>
          : services.map((s) => <ServiceCard key={s.name} service={s} busy={!!busy} onToggle={() => void toggle(s)} />)}
      </div>
      <DecoderSection />
      <div className="space-y-2.5">
        <div className="flex items-center justify-between"><SectionLabel>Logs</SectionLabel><span className="text-11 text-faint">click to open the tail</span></div>
        {logs === null ? (!error && <Spinner />) : logs.length === 0 ? <p className="text-12 text-muted">No logs.</p> : (
          <div className="p-1 space-y-0.5 rounded-lg border border-edge-card bg-app">
            {logs.map((l) => (
              <button key={l.name} type="button" onClick={() => setTail(l)} className="flex items-center gap-2.5 w-full h-9 px-3 rounded-md text-left hover:bg-rowhover">
                <FileText size={rem(13)} className="text-faint shrink-0" />
                <span className="flex-1 min-w-0 truncate font-mono text-12 text-ink">{l.label || l.name}</span>
                <span className="font-mono text-11 text-faint">{formatDateTime(num(l.modifiedUnixMs))}</span>
                <span className="w-14 text-right font-mono text-11 text-muted">{formatBytes(num(l.sizeBytes))}</span>
                <ChevronRight size={rem(14)} className="text-faint shrink-0" />
              </button>
            ))}
          </div>
        )}
      </div>
    </Modal>
  )
}
