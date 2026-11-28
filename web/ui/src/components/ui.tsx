import { Check, Copy, X } from 'lucide-react'
import { rem } from '../lib/scale'
import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { formatDuration, durationTone, num, preciseDuration, reasonPhrase, shortMethod, statusTone, type Tone } from '../lib/format'

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ')
}

type Variant = 'default' | 'primary' | 'outline' | 'active' | 'stop' | 'force' | 'danger' | 'destructive' | 'ghost'
const FORCE = 'tone-red tint [--a:10%] border border-[color-mix(in_srgb,var(--red)_40%,transparent)] font-semibold'
const VARIANTS: Record<Variant, string> = {
  default: 'bg-raised border border-edge text-body hover:border-edge-strong',
  primary: 'bg-primary border border-transparent text-white font-semibold',
  outline: 'bg-transparent border border-edge-strong text-body hover:bg-hover',
  active: 'tone-blue tint [--a:12%] border border-[color-mix(in_srgb,var(--blue)_40%,transparent)]',
  stop: 'tone-red bg-raised border border-[color-mix(in_srgb,var(--red)_40%,transparent)]',
  force: FORCE,
  danger: FORCE,
  destructive: 'bg-red border border-transparent text-white font-semibold',
  ghost: 'border border-transparent text-faint hover:text-ink hover:bg-hover',
}
const SIZES = { md: 'h-8 px-3 text-12 rounded-md gap-1.5', sm: 'h-6.5 px-2.5 text-11 rounded-md gap-1.5', xs: 'h-5.5 px-2 text-11 rounded-[5px] gap-1.5' }
const ICON_PADDING = { md: 'pr-3.5', sm: 'pr-3', xs: 'pr-2.5' }

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant
  size?: keyof typeof SIZES
  icon?: ReactNode
  tooltip?: string
}
export function Button({ variant = 'default', size = 'md', icon, tooltip, className, children, ...rest }: ButtonProps) {
  return (
    <button type="button" data-tooltip={tooltip} {...rest}
      className={cx('inline-flex items-center justify-center whitespace-nowrap shrink-0 disabled:opacity-40',
        !['primary', 'destructive', 'force', 'danger'].includes(variant) && 'font-medium', VARIANTS[variant], SIZES[size], !!icon && ICON_PADDING[size], className)}>
      {icon && <span className={cx('inline-flex items-center shrink-0', ['default', 'outline', 'ghost'].includes(variant) && 'text-muted')}>{icon}</span>}{children}
    </button>
  )
}

export function IconButton({ label, className, size = 32, framed, children, ...rest }: Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'aria-label'> & { label: string; size?: number; framed?: boolean }) {
  return (
    <button type="button" title={label} aria-label={label} style={{ width: rem(size), height: rem(size) }} {...rest}
      className={cx('inline-flex items-center justify-center shrink-0 rounded-md hover:text-ink hover:bg-hover disabled:opacity-30',
        framed ? 'bg-raised border border-edge text-body hover:border-edge-strong' : 'text-muted', className)}>
      {children}
    </button>
  )
}

// The two compare sides; nothing else wears these hues (SPEC §8.3).
export type Side = 'A' | 'B'
export const SIDES: Side[] = ['A', 'B']

/** The compare pick: a picked row shows which side it is, in that side's colour. */
export function PickBox({ side, onPick }: { side: Side | null; onPick: () => void }) {
  return (
    <button type="button" role="checkbox" aria-checked={!!side} aria-label={side ? `Picked as ${side}; unpick` : 'Pick for compare'} title={side ? `Picked as ${side}; unpick` : 'Pick for compare'}
      onClick={(e) => { e.stopPropagation(); onPick() }}
      className={cx('flex items-center justify-center w-3.5 h-3.5 rounded-[3px] shrink-0 mr-2 font-sans text-10 font-bold leading-none',
        side ? `${side === 'A' ? 'bg-cyan' : 'bg-pink'} text-onsolid` : 'border-[1.5px] border-edge-check')}>
      {side}
    </button>
  )
}

const BADGE = { sm: 'h-4.5 text-10 px-1.5', md: 'h-5 text-11 px-1.5', lg: 'h-5.5 text-12 px-1.75' }
export function Badge({ tone = 'grey', size = 'md', strong, title, children }: { tone?: Tone; size?: keyof typeof BADGE; strong?: boolean; title?: string; children: ReactNode }) {
  return <span title={title} className={cx('inline-flex items-center gap-0.5 rounded font-mono font-medium tint shrink-0', `tone-${tone}`, strong && '[--a:20%]', BADGE[size])}>{children}</span>
}

export function MethodBadge({ method, size }: { method?: string; size?: keyof typeof BADGE }) {
  if (!method) return <span className="text-dim font-mono">—</span>
  return <Badge size={size} title={method}>{shortMethod(method)}</Badge>
}

export function StatusBadge({ status, error, size }: { status?: number; error?: string; size?: keyof typeof BADGE }) {
  if (!status && error) return <Badge tone="red" size={size} strong title={error}>err</Badge>
  if (!status) return <span className="text-faint font-mono">···</span>
  const title = `${status} ${reasonPhrase(status)}${error ? `\n${error}` : ''}`
  return <Badge tone={statusTone(status)} size={size} strong={!!error} title={title}>{status}{error ? <span aria-label="error" className="text-amber-fg text-[0.5625rem]">⚠</span> : null}</Badge>
}

export function DurationBadge({ micros }: { micros?: string }) {
  const us = num(micros)
  const tone = durationTone(us)
  if (!tone) return <span className="text-dim font-mono">—</span>
  return <Badge tone={tone} title={preciseDuration(us)}>{formatDuration(us)}</Badge>
}

export function Pill({ tone = 'grey', dot, size = 'md', children }: { tone?: Tone; dot?: boolean; size?: 'md' | 'sm'; children: ReactNode }) {
  return (
    <span className={cx('inline-flex items-center gap-1.25 tint font-semibold shrink-0 whitespace-nowrap', `tone-${tone}`,
      size === 'sm' ? 'h-5 px-2 rounded-[10px] text-10 [--a:10%]' : 'h-5.5 px-2.5 rounded-[11px] text-11')}>
      {dot && <span className="w-1.5 h-1.5 rounded-full pulse" style={{ background: 'var(--t)' }} />}{children}
    </span>
  )
}

export function Banner({ tone = 'red', onDismiss, singleLine, children }: { tone?: Tone; onDismiss?: () => void; singleLine?: boolean; children: ReactNode }) {
  return (
    <div role="alert" className={cx('flex rounded-md tint [--a:10%] border text-12', `tone-${tone}`,
      singleLine ? 'items-center h-10 pl-3.5 pr-3 gap-2.5' : 'items-start gap-2 px-3 py-2.25')}
      style={{ borderColor: 'color-mix(in srgb, var(--t) 30%, transparent)', color: `var(--${tone}-fg2)` }}>
      <span className="font-bold" style={{ color: `var(--${tone}-fg)` }}>!</span>
      <span className={cx('flex-1 min-w-0', singleLine ? 'truncate' : 'break-words')}>{children}</span>
      {onDismiss && <button type="button" aria-label="Dismiss" title="Dismiss" onClick={onDismiss} className="opacity-70 hover:opacity-100"><X size={rem(13)} /></button>}
    </div>
  )
}

export function Spinner({ size = 12 }: { size?: number }) {
  return <span aria-label="Loading" className="inline-block shrink-0 rounded-full border-2 border-dashed border-accent spin" style={{ width: rem(size), height: rem(size) }} />
}

export function Field({ label, required, help, children }: { label: string; required?: boolean; help?: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="block mb-1.5 text-12 font-medium text-body">{label}{required && <span className="text-red-fg"> *</span>}</span>
      {children}
      {help && <span className="block mt-1.5 text-11 text-faint">{help}</span>}
    </label>
  )
}

export const inputClass = 'td-input w-full h-8 px-2.5 rounded-md bg-app border border-edge-input text-ink font-mono text-12 placeholder:text-faint disabled:opacity-50'
export const selectClass = cx(inputClass, 'td-select pr-6')

export function Keycap({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex items-center justify-center h-4 px-1 rounded-[3px] border border-edge bg-well font-mono text-10 font-normal text-muted shrink-0">{children}</kbd>
}

export function SectionLabel({ children, count }: { children: ReactNode; count?: number }) {
  return <span className="text-10 font-semibold uppercase text-faint">{children}{count !== undefined ? <span className="ml-1.5 text-dim font-mono font-normal normal-case">{count}</span> : null}</span>
}

export function Card({ title, count, meta, actions, children, tone, headerClassName, bodyClassName }: {
  title?: ReactNode; count?: number; meta?: ReactNode; actions?: ReactNode; children?: ReactNode; tone?: Tone
  headerClassName?: string; bodyClassName?: string
}) {
  return (
    <section className={cx('rounded-lg border bg-raised', tone ? `tone-${tone}` : 'border-edge-card')} style={tone ? { borderColor: 'color-mix(in srgb, var(--t) 40%, transparent)' } : undefined}>
      {(title || actions) && (
        <header className={cx('td-card-header flex items-center gap-2 pl-3', actions ? 'pr-2' : 'pr-3', headerClassName)}>
          <SectionLabel count={count}>{title}</SectionLabel>
          {meta && <span className="text-10 font-mono text-faint truncate min-w-0">{meta}</span>}
          <span className="flex-1" />
          {actions}
        </header>
      )}
      <div className={cx('td-card-body', bodyClassName)}>{children}</div>
    </section>
  )
}

export function CopyButton({ text, label, size = 13, disabled, tooltip }: { text: string | (() => string); label?: string; size?: number; disabled?: boolean; tooltip?: string }) {
  const [done, setDone] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  const copy = async () => {
    await navigator.clipboard.writeText(typeof text === 'string' ? text : text())
    setDone(true)
    clearTimeout(timer.current)
    timer.current = setTimeout(() => setDone(false), 1200)
  }
  if (label) return <button type="button" disabled={disabled} data-tooltip={tooltip} onClick={copy} className="text-11 text-muted enabled:hover:text-ink disabled:opacity-40">{done ? '✓ Copied' : label}</button>
  return <IconButton label="Copy" size={26} onClick={copy}>{done ? <Check size={size} className="text-green-fg" /> : <Copy size={size} />}</IconButton>
}

// Width and height are layout px; the height shrinks to fit a short window.
// Escape closes the topmost modal only; capture phase, so it can't also clear the flow
// selection underneath.
const stack: symbol[] = []
export function Modal({ title, width, height, headerExtra, headerControls, headerClassName, bodyClassName, footer, onClose, children, flush }: {
  title: ReactNode; width: number; height?: number; headerExtra?: ReactNode; headerControls?: ReactNode; headerClassName?: string; bodyClassName?: string; footer?: ReactNode
  onClose: () => void; children: ReactNode; flush?: boolean
}) {
  const closeRef = useRef(onClose)
  useEffect(() => { closeRef.current = onClose })
  useEffect(() => {
    const id = Symbol()
    stack.push(id)
    const onKey = (e: KeyboardEvent) => {
      // Capture phase, so an open filter help has to say the Esc is its own.
      const own = e.target instanceof Element && e.target.closest('[data-owns-escape]')
      if (e.key === 'Escape' && !own && stack[stack.length - 1] === id) {
        e.stopPropagation()
        closeRef.current()
      }
    }
    document.addEventListener('keydown', onKey, true)
    return () => {
      stack.splice(stack.indexOf(id), 1)
      document.removeEventListener('keydown', onKey, true)
    }
  }, [])
  return createPortal(
    <div className="fixed inset-0 z-40 flex items-center justify-center p-6" style={{ background: 'color-mix(in srgb, var(--scrim) 80%, transparent)' }}>
      <div role="dialog" aria-modal="true" className="flex flex-col max-w-full max-h-full rounded-xl border border-edge-strong bg-raised" style={{ width: rem(width), height: height === undefined ? undefined : `min(${rem(height)}, 100%)`, boxShadow: '0 16px 40px var(--shadow)' }}>
        <header className={cx('td-modal-header flex items-center pl-5 pr-4 shrink-0 border-b border-edge',
          (height !== undefined || !!headerExtra || !!headerControls) && 'td-modal-header-tall', headerClassName)}>
          <h2 className="text-14 font-semibold text-ink whitespace-nowrap">{title}</h2>
          {headerExtra}
          <span className="flex-1" />
          {headerControls}
          <IconButton label="Close" size={24} onClick={onClose}><X size={rem(14)} /></IconButton>
        </header>
        <div className={cx('flex-1 min-h-0', flush ? 'flex flex-col' : 'overflow-auto px-5 pt-4.5 pb-5', !flush && (bodyClassName ?? 'space-y-4'))}>{children}</div>
        {footer && <footer className="flex items-center justify-end gap-2 h-15 pl-5 pr-4 shrink-0 border-t border-edge bg-head rounded-b-xl">{footer}</footer>}
      </div>
    </div>,
    document.body,
  )
}
