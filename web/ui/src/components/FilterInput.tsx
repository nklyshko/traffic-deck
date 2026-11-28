import { Search } from 'lucide-react'
import { rem } from '../lib/scale'
import { useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { opAtCaret, wordAtCaret, type HelpTerm } from '../lib/filter'
import { cx, Keycap } from './ui'

function Highlight({ text }: { text: string }) {
  // Split keeping the spaces, so the mirror's width matches the input's character for character.
  return <>{text.split(/(\s+)/).map((tok, i) => {
    const m = /^(!?)(~\w+)$/.exec(tok)
    if (!m) return <span key={i} className="text-ink">{tok}</span>
    return <span key={i} className={cx('font-medium', m[1] ? 'text-red-fg' : 'text-purple')}>{tok}</span>
  })}</>
}

function TermRow({ term, active, onPick }: { term: HelpTerm; active?: boolean; onPick: () => void }) {
  return (
    <button type="button" onMouseDown={(e) => e.preventDefault()} onClick={onPick}
      className={cx('group flex items-center gap-2 w-full h-6 px-2 rounded text-left text-11', active ? 'tint tone-blue [--a:12%]' : 'hover:bg-rowhover')}>
      <span className="flex items-center gap-1.5 w-26 font-mono shrink-0"><span className="text-purple font-medium">{term.op}</span>{term.arg && <span className="text-dim">{term.arg}</span>}</span>
      <span className={cx('truncate group-hover:text-body', active ? 'text-body' : 'text-muted')}>{term.meaning}</span>
      {active && <span className="ml-auto"><Keycap>⇥</Keycap></span>}
    </button>
  )
}

function Legend({ bareMatches }: { bareMatches: string }) {
  return (
    <div className="px-3 py-2.5 border-t border-edge bg-head rounded-b-lg text-11 text-faint">
      <div className="space-y-0.5">
        <div>space = AND · ! negates</div>
        <div>arguments are unanchored RE2 regexes · a bare word matches the {bareMatches}</div>
      </div>
      <div className="flex items-center gap-1.25 mt-2"><Keycap>↑↓</Keycap>move<Keycap>⇥</Keycap>insert<Keycap>Esc</Keycap>close<span className="flex-1" /><Keycap>Ctrl Space</Keycap>reopen</div>
    </div>
  )
}

interface Props {
  value: string
  onChange: (v: string) => void
  onSubmit?: () => void
  terms: HelpTerm[]
  examples: string[][]
  placeholder: string
  trailing?: ReactNode
  extraHelp?: string
  bareMatches?: string
}

// The input shows one expression; a mirror behind transparent text colours its terms.
export function FilterInput({ value, onChange, onSubmit, terms, examples, placeholder, trailing, extraHelp, bareMatches = 'URL' }: Props) {
  const input = useRef<HTMLInputElement>(null)
  const mirror = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  const [caret, setCaret] = useState(0)
  const [active, setActive] = useState(-1) // -1: nothing highlighted
  const [scroll, setScroll] = useState(0)

  const typing = opAtCaret(value, caret)
  const matches = useMemo(() => (typing ? terms.filter((t) => t.op.startsWith(typing.prefix)).sort((a, b) => a.op.length - b.op.length) : []), [typing, terms])
  const emptyTerm = !wordAtCaret(value, caret).word
  const mode: 'all' | 'narrow' | null = !open ? null : typing ? (matches.length ? 'narrow' : null) : emptyTerm ? 'all' : null
  const flat = mode === 'all' ? terms : matches
  // The full help opens unhighlighted, so Tab leaves the field until an arrow picks a row;
  // completions while typing an op start on their first row.
  const current = active >= 0 && active < flat.length ? active : mode === 'all' ? -1 : 0
  const groups = useMemo(() => [...new Set(terms.map((t) => t.group))], [terms])

  useLayoutEffect(() => {
    if (mirror.current && input.current) mirror.current.scrollLeft = input.current.scrollLeft
  })

  const change = (next: string, at: number) => {
    onChange(next)
    setCaret(at)
    setActive(-1)
    setOpen(!next.trim() || !!opAtCaret(next, at))
  }
  const insert = (term: HelpTerm) => {
    const start = typing ? typing.start : caret
    const end = typing ? typing.end + (value[typing.end] === ' ' ? 1 : 0) : caret
    const sep = !typing && start > 0 && value[start - 1] !== ' ' ? ' ' : ''
    const text = `${sep}${term.op} `
    const next = value.slice(0, start) + text + value.slice(end)
    const at = start + text.length
    onChange(next)
    setCaret(at)
    setOpen(false)
    requestAnimationFrame(() => {
      input.current?.focus()
      input.current?.setSelectionRange(at, at)
    })
  }
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.ctrlKey && e.key === ' ') {
      e.preventDefault()
      setCaret(e.currentTarget.selectionStart ?? 0)
      setActive(0)
      setOpen(true)
    } else if (mode && e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      setOpen(false)
    } else if (mode && e.key === 'ArrowDown') {
      e.preventDefault()
      setActive(current < 0 ? 0 : (current + 1) % flat.length)
    } else if (mode && e.key === 'ArrowUp') {
      e.preventDefault()
      setActive(current < 0 ? flat.length - 1 : (current - 1 + flat.length) % flat.length)
    } else if (mode && e.key === 'Tab' && flat[current]) {
      e.preventDefault()
      insert(flat[current])
    } else if (e.key === 'Enter') {
      setOpen(false)
      onSubmit?.()
    }
  }

  return (
    <div className="relative flex-1 min-w-45">
      <div className="flex items-center gap-1.75 h-8 px-2.5 rounded-md bg-well border border-edge-input focus-within:border-accent focus-within:shadow-[0_0_0_3px_color-mix(in_srgb,var(--blue)_20%,transparent)]">
        <Search size={rem(13)} className="text-faint shrink-0" />
        <div className="relative flex-1 min-w-0 h-full font-mono text-12">
          <div ref={mirror} aria-hidden className="absolute inset-0 flex items-center overflow-hidden whitespace-pre pointer-events-none">
            {value ? <span><Highlight text={value} /></span> : <span className="text-dim">{placeholder}</span>}
          </div>
          <input ref={input} value={value} aria-label="Filter expression" spellCheck={false} autoComplete="off" data-owns-escape={mode ? '' : undefined}
            className="absolute inset-0 w-full bg-transparent text-transparent caret-accent outline-none! border-0! shadow-none! font-mono text-12"
            onChange={(e) => change(e.target.value, e.target.selectionStart ?? 0)}
            onFocus={() => { setActive(-1); setOpen(!value.trim()) }} onBlur={() => setOpen(false)}
            onSelect={(e) => {
              const at = e.currentTarget.selectionStart ?? 0
              setCaret(at)
              // Walking off an op closes the help; only typing or Ctrl-Space opens it again.
              if (value.trim() && !opAtCaret(value, at)) setOpen(false)
            }}
            onScroll={(e) => {
              setScroll(e.currentTarget.scrollLeft)
              if (mirror.current) mirror.current.scrollLeft = e.currentTarget.scrollLeft
            }}
            onKeyDown={onKey} />
        </div>
        {trailing}
      </div>
      {mode === 'all' && (
        <div className="absolute z-30 top-[calc(100%+6px)] left-0 w-160 max-w-[85vw] rounded-lg border border-edge-strong bg-toast" style={{ boxShadow: '0 8px 24px var(--shadow)' }}>
          <div className="p-3 border-b border-edge">
            <div className="mb-2 text-10 font-semibold uppercase text-faint">Examples</div>
            <div className="flex flex-wrap gap-1.5">
              {examples.map(([label, expr]) => (
                <button key={label} type="button" onMouseDown={(e) => e.preventDefault()} onClick={() => { onChange(expr); setOpen(false) }}
                  className="inline-flex items-center gap-1.5 h-5.5 px-2.25 rounded-full bg-app border border-edge text-11 text-body hover:border-edge-strong">
                  <span className="font-medium">{label}</span><span className="font-mono text-10"><Highlight text={expr} /></span>
                </button>
              ))}
            </div>
          </div>
          <div className="columns-2 gap-3 px-1 py-1.5">
            {groups.map((g) => (
              <div key={g} className="break-inside-avoid">
                <div className="flex items-center h-6 px-2 text-10 font-semibold uppercase text-faint">{g}</div>
                {terms.filter((t) => t.group === g).map((t) => <TermRow key={t.op} term={t} active={flat[current] === t} onPick={() => insert(t)} />)}
              </div>
            ))}
          </div>
          {extraHelp && <div className="px-3 pb-2 text-11 text-faint">{extraHelp}</div>}
          <Legend bareMatches={bareMatches} />
        </div>
      )}
      {mode === 'narrow' && typing && (
        // Mono at the input's size, so `ch` here is one character of the expression above.
        <div className="absolute z-30 top-[calc(100%+6px)] w-110 max-w-[85vw] rounded-lg border border-edge-strong bg-toast font-mono text-12"
          style={{ left: `max(0px, min(calc(2rem + ${typing.start}ch - ${scroll}px), calc(100% - 27.5rem)))`, boxShadow: '0 8px 24px var(--shadow)' }}>
          <div className="p-1.5 font-sans">{matches.map((t, i) => <TermRow key={t.op} term={t} active={i === current} onPick={() => insert(t)} />)}</div>
          <div className="font-sans"><Legend bareMatches={bareMatches} /></div>
        </div>
      )}
    </div>
  )
}
