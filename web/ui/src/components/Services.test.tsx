import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { DecoderStatus } from './Services'
import * as api from '../lib/api'
import type { DecoderList } from '../lib/types'

const data: DecoderList = {
  running: true, version: '0.4.0+gaaa', status: 'configuration changed; sync required',
  decoders: [
    { name: 'xmpp', source: '<local>/xmpp.py', match: [{ host: ['example.test'], needsRpc: true }] },
    { name: 'xmpp', source: '<local>/xmpp.py', transport: 'DECODER_TRANSPORT_WS',
      wsFrames: ['text'], match: [{ host: ['example.test'], pathPrefix: ['/chat'], combine: 'DECODER_MATCH_MODE_ALL' }] },
  ],
  diagnostics: [{ source: '<local>/bad.py', name: 'broken', error: 'ImportError: <missing>' }],
}
const render = (state: DecoderList | null, error = '', busy = false) => renderToStaticMarkup(createElement(DecoderStatus, {
  data: state, error, busy, onRefresh: () => {}, onReload: () => {}, onRestart: () => {},
}))

afterEach(() => vi.unstubAllGlobals())

describe('decoder service settings', () => {
  it('shows version, pending configuration, descriptor provenance and separate diagnostics', () => {
    const html = render(data)
    for (const text of ['running', '0.4.0+gaaa', 'sync required', 'xmpp', '>TCP<', '>WS<', 'WS frames: text', 'DECODER_MATCH_MODE_ALL',
      'Match rules', 'example.test', 'needsRpc', 'Discovery diagnostics', 'broken', 'ImportError: &lt;missing&gt;']) expect(html).toContain(text)
    expect(html).toContain('&lt;local&gt;/xmpp.py')
    expect(html).not.toContain('<missing>')
    expect(html).toContain('Reload')
    expect(html).toContain('Restart')
    expect(html).not.toContain('>Install<')
  })

  it('renders same-name TCP and WS registrations separately, including omitted protojson TCP', () => {
    const html = render(data)
    expect(html.match(/<li /g)).toHaveLength(2)
    expect(html.match(/>xmpp</g)).toHaveLength(2)
    expect(html.match(/>TCP</g)).toHaveLength(1)
    expect(html.match(/>WS</g)).toHaveLength(1)
    expect(render({ decoders: [{ name: 'tcp-only', transport: 'DECODER_TRANSPORT_TCP' }] })).toContain('>TCP<')
    expect(render({ decoders: [{ name: 'tcp-only', transport: 'DECODER_TRANSPORT_UNSPECIFIED' }] })).toContain('>TCP<')
  })

  it('distinguishes loading, failed inspection, stopped/empty and stale state', () => {
    expect(render(null, '', true)).toContain('Loading decoder state')
    expect(render(null, '', true).match(/disabled=""/g)).toHaveLength(3)
    expect(render(null, 'gateway offline')).toContain('gateway offline')
    expect(render(null, 'gateway offline')).not.toContain('No protocol decoders')
    expect(render({})).toContain('stopped')
    expect(render({})).toContain('No protocol decoders loaded.')
    expect(render({})).toContain('—')
    expect(render(data, 'restart failed')).toContain('Last loaded decoder state is shown.')
    expect(render(data, 'restart failed')).toContain('0.4.0+gaaa')
  })
})

describe('decoder management API', () => {
  it('uses same-origin JSON RPC and keeps the complete list response', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify(data)))
    vi.stubGlobal('fetch', fetch)
    expect(await api.listDecoders()).toEqual(data)
    expect(fetch).toHaveBeenLastCalledWith('/api/rpc/ListDecoders', expect.objectContaining({
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
    }))
    fetch.mockResolvedValue(new Response(JSON.stringify(data)))
    expect(await api.reloadDecoders()).toEqual(data)
    expect(fetch).toHaveBeenLastCalledWith('/api/rpc/ReloadDecoders', expect.objectContaining({ body: '{}' }))
    fetch.mockResolvedValue(new Response(JSON.stringify(data)))
    await api.reloadDecoders({ restart: true, version: '0.4.0+gaaa', activate: true })
    expect(fetch).toHaveBeenLastCalledWith('/api/rpc/ReloadDecoders', expect.objectContaining({
      body: JSON.stringify({ restart: true, version: '0.4.0+gaaa', activate: true }),
    }))
  })

  it('propagates gateway errors instead of claiming a successful reload', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('host unavailable', { status: 503 })))
    await expect(api.reloadDecoders({ restart: true })).rejects.toThrow('host unavailable')
  })
})
