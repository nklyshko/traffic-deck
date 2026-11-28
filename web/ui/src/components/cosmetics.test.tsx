import { createElement, type FunctionComponent } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { Badge, Banner, Button, Card, Field, IconButton, Keycap, Pill, Spinner, StatusBadge } from './ui'
import { BodyCard, NameValue } from './Details'
import { Decoded } from './Decode'

const render = <P extends object>(component: FunctionComponent<P>, props: P) => renderToStaticMarkup(createElement(component, props))

describe('approved cosmetic decisions', () => {
  it('keeps action roles distinct and gives icon buttons asymmetric padding', () => {
    const button = render(Button, { icon: '+', size: 'xs', children: 'Copy' })
    expect(button).toContain('font-medium')
    expect(button).toContain('gap-1.5')
    expect(button).toContain('pr-2.5')
    expect(render(Button, { variant: 'active' })).toContain('[--a:12%]')
    expect(render(Button, { variant: 'stop' })).toContain('bg-raised')
    expect(render(Button, { variant: 'outline' })).toContain('bg-transparent')
    expect(render(Button, { variant: 'force' })).toContain('[--a:10%]')
    expect(render(Button, { variant: 'force' })).toContain('font-semibold')
    expect(render(IconButton, { label: 'Back', framed: true })).toContain('bg-raised border border-edge text-body')
    expect(render(IconButton, { label: 'Row action' })).not.toContain('bg-raised')
  })

  it('limits strong badge tint to errors and supports small status pills', () => {
    expect(render(StatusBadge, { status: 200 })).not.toContain('[--a:20%]')
    expect(render(StatusBadge, { status: 500, error: 'Synthetic error' })).toContain('[--a:20%]')
    expect(render(StatusBadge, { status: 500, error: 'Synthetic error' })).toContain('text-amber-fg')
    expect(render(StatusBadge, { error: 'Synthetic error' })).toContain('err')
    expect(render(Badge, { children: 'HTTP' })).not.toContain('[--a:20%]')
    expect(render(Pill, { size: 'sm', children: 'Live' })).toContain('h-5 px-2')
    expect(render(Pill, { size: 'sm', children: 'Live' })).toContain('[--a:10%]')
    expect(render(Pill, { children: 'Live' })).toContain('font-semibold')
  })

  it('uses raised cards, mono metadata, zero counts, softer banners and shared keycaps', () => {
    const card = render(Card, { title: 'Headers', count: 0, meta: 'HTTP/2', actions: 'Copy' })
    expect(card).toContain('bg-raised')
    expect(card).toContain('pr-2')
    expect(card).toContain('text-10 font-mono')
    expect(card).toContain('>0</span>')
    expect(render(Banner, { children: 'Synthetic notice' })).toContain('[--a:10%]')
    expect(render(Banner, { children: 'Synthetic notice' })).toContain('--red-fg2')
    expect(render(Field, { label: 'Source', help: 'Hint', children: createElement('input') })).toContain('mt-1.5')
    expect(render(Keycap, { children: 'Tab' })).toContain('h-4')
    expect(render(Spinner, {})).toContain('border-dashed')
    expect(render(Spinner, {})).toContain('width:0.75rem;height:0.75rem')
  })

  it('keeps distinct fixed name grids for Details and frame metadata', () => {
    const fitted = render(NameValue, { name: 'a', value: 'b', decode: false })
    const details = render(NameValue, { name: 'a', value: 'b', decode: false, layout: 'details' })
    expect(fitted).toContain('gap-2')
    expect(fitted).toContain('var(--name-col, 8.25rem)')
    expect(details).toContain('gap-3')
    expect(details).toContain('width:8.25rem')
    const frame = render(NameValue, { name: 'a', value: 'b', decode: false, layout: 'frame' })
    expect(frame).toContain('gap-3')
    expect(frame).toContain('width:7.5rem')
  })

  it('keeps compact inline decoding separate from standalone decoder composition', () => {
    const jwt = 'eyJhbGciOiJub25lIn0.eyJleHAiOjF9.'
    const compact = render(Decoded, { value: jwt, compact: true })
    const standalone = render(Decoded, { value: jwt })
    expect(compact).not.toContain('<section')
    expect(compact).toContain('header')
    expect(compact).toContain('payload')
    expect(compact).toContain('Signature is not verified.')
    expect(standalone.match(/<section/g)).toHaveLength(3)
  })

  it('leaves body scrolling to the Details pane, with a taller switch header', () => {
    const body = render(BodyCard, {
      title: 'Body', body: { inline: 'aGVsbG8=', size: '5', contentType: 'text/plain' },
      load: async () => null, filename: 'synthetic', onDecode: () => {},
    })
    expect(body).toContain('h-9')
    expect(body).toContain('pb-2.5')
    expect(body).not.toContain('max-h-105')
    expect(body).not.toContain('overflow-auto')
  })
})
