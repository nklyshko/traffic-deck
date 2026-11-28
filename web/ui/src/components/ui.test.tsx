import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { SearchBox } from './Choice'
import { FilterInput } from './FilterInput'
import { Banner, Button, Card, IconButton, inputClass, Keycap, Pill, Spinner, StatusBadge } from './ui'

const classes = (html: string) => html.match(/class="([^"]*)"/)?.[1].split(' ') ?? []

describe('shared cosmetic variants', () => {
  it('keeps Stop, Cancel and Force close visually distinct', () => {
    expect(classes(renderToStaticMarkup(<Button variant="stop">Stop</Button>))).toEqual(expect.arrayContaining(['bg-raised', 'tone-red', 'font-medium']))
    expect(classes(renderToStaticMarkup(<Button variant="outline">Cancel</Button>))).toEqual(expect.arrayContaining(['bg-transparent', 'border-edge-strong']))
    expect(classes(renderToStaticMarkup(<Button variant="force">Force close</Button>))).toEqual(expect.arrayContaining(['tint', '[--a:10%]', 'font-semibold']))
  })

  it('adds optical right padding and a muted default icon without changing its label', () => {
    const html = renderToStaticMarkup(<Button size="xs" icon={<svg />}>Retry</Button>)
    expect(classes(html)).toEqual(expect.arrayContaining(['gap-1.5', 'pr-2.5', 'font-medium']))
    expect(html).toContain('text-muted')
    expect(html).toContain('Retry')
  })

  it('frames toolbar icon buttons only when requested', () => {
    expect(classes(renderToStaticMarkup(<IconButton label="Refresh" framed />))).toEqual(expect.arrayContaining(['bg-raised', 'border-edge', 'text-body']))
    expect(classes(renderToStaticMarkup(<IconButton label="Refresh" />))).not.toContain('border-edge')
  })

  it('emphasizes error statuses and keeps the warning amber', () => {
    expect(classes(renderToStaticMarkup(<StatusBadge error="failed" />))).toContain('[--a:20%]')
    const html = renderToStaticMarkup(<StatusBadge status={502} error="failed" />)
    expect(classes(html)).toContain('gap-0.5')
    expect(html).toContain('text-amber-fg text-[0.5625rem]')
  })

  it('offers a compact semibold status pill', () => {
    expect(classes(renderToStaticMarkup(<Pill size="sm">live</Pill>))).toEqual(expect.arrayContaining(['h-5', 'px-2', 'text-10', 'gap-1.25', 'font-semibold', '[--a:10%]']))
    expect(classes(renderToStaticMarkup(<Pill>closed</Pill>))).toContain('h-5.5')
  })

  it('uses the stronger banner text token and a single-colour spinner', () => {
    const banner = renderToStaticMarkup(<Banner tone="red">Failed</Banner>)
    expect(banner).toContain('var(--red-fg2)')
    expect(classes(banner)).toEqual(expect.arrayContaining(['[--a:10%]', 'py-2.25', 'rounded-md']))
    const spinner = renderToStaticMarkup(<Spinner />)
    expect(classes(spinner)).toEqual(expect.arrayContaining(['border-dashed', 'border-accent']))
    expect(spinner).toContain('width:0.75rem;height:0.75rem')
  })

  it('lets card utilities override component-layer geometry defaults', () => {
    const html = renderToStaticMarkup(<Card title="Body" meta="json" headerClassName="h-9" bodyClassName="pb-0">Body</Card>)
    expect(classes(html)).toContain('bg-raised')
    expect(html).toContain('td-card-header')
    expect(html).toContain('h-9')
    expect(html).not.toContain('h-8')
    expect(html).toContain('class="td-card-body pb-0"')
    expect(html).toContain('text-10 font-mono text-faint')
  })

  it('shares a fixed-height bordered keycap and app-surface input', () => {
    expect(classes(renderToStaticMarkup(<Keycap>Esc</Keycap>))).toEqual(expect.arrayContaining(['h-4', 'rounded-[3px]', 'border-edge']))
    expect(inputClass.split(' ')).toEqual(expect.arrayContaining(['bg-app', 'placeholder:text-faint']))
  })
})

describe('search and filter styling', () => {
  it('keeps the choice search border unchanged on focus', () => {
    const html = renderToStaticMarkup(<SearchBox query="" onQuery={() => {}} shown={8} total={8} label="Search choices" />)
    expect(classes(html)).toEqual(expect.arrayContaining(['gap-1.75', 'pr-2', 'border-edge-input']))
    expect(html).not.toContain('focus-within:border-accent')
    expect(html).toContain('caret-accent')
  })

  it('colours an entire negated operator red and leaves arguments plain', () => {
    const html = renderToStaticMarkup(<FilterInput value="!~t image ~c 200" onChange={() => {}} terms={[]} examples={[]} placeholder="Filter" />)
    expect(html).toContain('class="font-medium text-red-fg">!~t</span>')
    expect(html).toContain('class="font-medium text-purple">~c</span>')
    expect(html).toContain('class="text-ink">image</span>')
    expect(html).toContain('caret-accent')
  })
})
