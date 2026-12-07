// @vitest-environment jsdom

import type { DocumentViewServerProps } from 'payload'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { getAuthorization } from '../../src/access/authorization'
import { loadAssetPanel } from '../../src/application/assetPanel'
import AssetView from '../../src/components/AssetView'
import { nvdApplicabilityIncomplete } from '../../src/vulnerabilities/match'

vi.mock('../../src/access/authorization', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/access/authorization')>()),
  getAuthorization: vi.fn(),
}))
vi.mock('../../src/application/assetPanel', () => ({ loadAssetPanel: vi.fn() }))
vi.mock('../../src/vulnerabilities/match', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/vulnerabilities/match')>()),
  nvdApplicabilityIncomplete: vi.fn(async () => false),
}))
vi.mock('../../src/components/DeviceIdentity', () => ({ default: () => null }))
vi.mock('../../src/components/AssetVulnerabilityReviewActions', () => ({ default: () => null }))
vi.mock('@payloadcms/ui', async () => {
  const { createElement } = await import('react')
  return {
    Banner: ({ children }: { children: React.ReactNode }) => createElement('div', null, children),
    Button: ({ children, el, url, ...props }: Record<string, unknown>) =>
      createElement(
        el === 'link' || el === 'anchor' ? 'a' : 'button',
        { ...props, href: url, margin: undefined, buttonStyle: undefined },
        children as never,
      ),
    ConfirmationModal: ({ body }: { body: React.ReactNode }) => createElement('div', null, body),
    CopyToClipboard: () => null,
    Link: ({
      children,
      href,
      ...rest
    }: {
      children: React.ReactNode
      href: string
      scroll?: boolean
    }) => createElement('a', { href, ...rest, scroll: undefined }, children),
    useConfig: () => ({ config: { routes: { api: '/api' } } }),
    useModal: () => ({ openModal: vi.fn() }),
  }
})
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: vi.fn() }) }))

type Panel = Awaited<ReturnType<typeof loadAssetPanel>>
type Finding = Panel['vulnerabilityFindings'][number]
const finding = (index: number, cvssScore?: number): Finding => ({
  assetID: 'asset-1',
  assetName: 'PLC 1',
  assessment: 'matched',
  revision: 0,
  status: 'unconfirmed',
  match: {
    cve: `CVE-2099-${String(1000 + index)}`,
    constraint: '< 2.0',
    cvssScore,
    knownExploited: index === 1,
    matchedVendor: 'example',
    matchedProduct: 'controller',
    version: '1.0',
    versionEvidence: 'firmware',
  },
})
const findings = [
  ...Array.from({ length: 27 }, (_, index) => finding(index + 1, 8)),
  finding(28, 9.8),
  finding(29, 5),
  finding(30, 0),
  finding(31),
  { ...finding(1, 8), assetID: 'module-1', assetName: 'CPU module' },
]
const longDescription = 'A crafted request interrupts controller operation. '.repeat(12)
let props: DocumentViewServerProps
let panel: Panel
let descriptionRead: ReturnType<typeof vi.fn>

const render = async (params: Record<string, string | string[]> = {}) => {
  const element = document.createElement('div')
  element.innerHTML = renderToStaticMarkup(
    await AssetView({ ...props, searchParams: { tab: 'security', ...params } }),
  )
  return element
}
const follow = (link: Element) => {
  const url = new URL(link.getAttribute('href')!, 'http://localhost')
  return render(Object.fromEntries(url.searchParams))
}
const rows = (element: Element) => [
  ...element.querySelectorAll('.asset-view__security-findings li'),
]

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(getAuthorization).mockResolvedValue({
    isAdmin: false,
    writableSiteIDs: [],
  } as never)
  panel = {
    definitions: { docs: [] },
    auditLogs: { docs: [] },
    observations: { docs: [] },
    topologyLinks: { docs: [] },
    endpointCount: { totalDocs: 0 },
    vulnerabilityFindings: findings,
    potentialVulnerabilities: [],
    resolvedVulnerabilities: [],
    historyScopeTruncated: false,
  } as unknown as Panel
  vi.mocked(loadAssetPanel).mockImplementation(async () => panel)
  descriptionRead = vi.fn(async ({ collection, where }) => ({
    docs:
      collection === 'tags'
        ? []
        : where.cve.in.map((cve: string) => ({
            cve,
            description: cve === 'CVE-2099-1001' ? longDescription : null,
            kevName: cve === 'CVE-2099-1029' ? 'Controller service interruption' : null,
          })),
  }))
  props = {
    doc: {
      id: 'asset-1',
      name: 'PLC 1',
      site: 'site-1',
      status: 'online',
      vulnerabilityCount: 31,
    },
    payload: {
      config: { routes: { admin: '/admin' } },
      find: descriptionRead,
      findByID: vi.fn(async () => ({ tags: [], manualTags: [] })),
    },
    initPageResult: { req: { user: { id: 'reader-1' } } },
    routeSegments: ['collections', 'assets', 'asset-1'],
  } as unknown as DocumentViewServerProps
})

describe('asset Security overview', () => {
  it('leads with both kinds of pending review and links to the correct decision', async () => {
    panel.vulnerabilityFindings = [
      { ...finding(1, 8), status: 'confirmed' },
      ...Array.from({ length: 26 }, (_, index) => ({
        ...finding(index + 2, 8),
        status: 'unconfirmed' as const,
      })),
    ]
    panel.potentialVulnerabilities = [
      { ...finding(50), match: { ...finding(50).match, reason: 'Product identity uncertain' } },
      {
        ...finding(51, 9.8),
        match: { ...finding(51, 9.8).match, knownExploited: true, reason: 'Version uncertain' },
      },
    ]
    const view = await render()
    const queue = view.querySelector('.asset-view__review-queue')!
    expect(view.querySelector('.asset-view__main')?.firstElementChild).toBe(queue)
    expect(queue.querySelector('h2')?.textContent).toBe('28 matches need review')
    expect(queue.textContent).toContain('26 unconfirmed open findings')
    expect(queue.textContent).toContain('2 potential matches')
    expect(queue.querySelector('a[href*="#finding-"]')?.getAttribute('href')).toBe(
      '/admin/collections/assets/asset-1/vulnerabilities?page=1#finding-asset-1:CVE-2099-1002',
    )
    expect(queue.querySelector('a[href$="#potential-matches"]')?.textContent).toBe(
      'Review potential matches',
    )
    expect(queue.querySelector('.asset-view__review-preview li')?.textContent).toContain(
      'CVE-2099-1051 on PLC 1 · Known exploited',
    )
    expect(view.querySelector('.asset-view__tabs a[href*="security"]')?.textContent).toContain(
      '28 to review',
    )
    expect(view.textContent).toContain('Confirmed findings remain open until you verify')
    expect(queue.querySelector('a[href="#open-vulnerability-findings"]')?.textContent).toBe(
      'Work on open findings',
    )
  })

  it('does not present a confirmed finding as a pending review', async () => {
    panel.vulnerabilityFindings = [{ ...finding(1, 8), status: 'confirmed' }]
    const view = await render()
    expect(view.querySelector('.asset-view__review-queue h2')?.textContent).toBe(
      'Review up to date',
    )
    expect(view.querySelector('.asset-view__tabs a[href*="security"]')?.textContent).not.toContain(
      'to review',
    )
  })

  it('warns when NVD years still need reimporting', async () => {
    vi.mocked(nvdApplicabilityIncomplete).mockResolvedValueOnce(true)
    expect((await render()).textContent).toContain(
      'Some NVD years need reimporting before automatic finding counts are complete.',
    )
  })

  it('shows Edit asset only to users with write access at the asset site', async () => {
    expect((await render()).textContent).not.toContain('Edit asset')
    vi.mocked(getAuthorization).mockResolvedValue({
      isAdmin: false,
      writableSiteIDs: ['site-1'],
    } as never)
    expect((await render()).querySelector('.asset-view__edit')?.getAttribute('href')).toBe(
      '/admin/collections/assets/asset-1/edit',
    )
  })
  it('previews catalog descriptions and links each hardware finding to its full details', async () => {
    const view = await render()
    expect(rows(view)).toHaveLength(25)
    expect(view.textContent).toContain('Showing 1–25 of 32 open findings')
    const first = rows(view)[0]!
    const preview = first.querySelector('.asset-view__vulnerability-description')!.textContent!
    expect(preview).toMatch(/^A crafted request interrupts controller operation\./)
    expect(preview.length).toBeLessThanOrEqual(281)
    expect(preview).toMatch(/…$/)
    expect(view.textContent).not.toContain(longDescription)
    expect(first.querySelector('h3 a')?.getAttribute('href')).toBe(
      '/admin/collections/assets/asset-1/vulnerabilities?page=1#finding-module-1:CVE-2099-1001',
    )
    expect(rows(view)[1]?.textContent).toContain('PLC 1')
    expect(rows(view)[1]?.querySelector('h3 a')?.getAttribute('href')).toContain(
      '#finding-asset-1:CVE-2099-1001',
    )
    expect(view.textContent).toContain('No description available.')
    expect(descriptionRead).toHaveBeenCalledWith(
      expect.objectContaining({
        collection: 'vulnerabilities',
        limit: 25,
        overrideAccess: false,
        req: props.initPageResult.req,
        select: { cve: true, description: true, kevName: true },
      }),
    )
    const cves = descriptionRead.mock.calls[0]![0].where.cve.in
    expect(cves.length).toBe(new Set(cves).size)
    descriptionRead.mockClear()
    await render({ tab: 'overview' })
    expect(descriptionRead).not.toHaveBeenCalled()
  })

  it('follows every severity filter, keeps totals stable, and clears back to all findings', async () => {
    const initial = await render()
    for (const [severity, count] of [
      ['CRITICAL', 1],
      ['HIGH', 28],
      ['MEDIUM', 1],
      ['LOW', 1],
      ['UNRATED', 1],
    ] as const) {
      const view = await follow(
        initial.querySelector(`.asset-view__severity-summary a[href$="severity=${severity}"]`)!,
      )
      const active = view.querySelector('.asset-view__severity-summary [aria-current="page"]')!
      expect(active.textContent).toBe(`${severity[0] + severity.slice(1).toLowerCase()}${count}`)
      expect(rows(view)).toHaveLength(Math.min(count, 25))
      expect(
        rows(view).every((row) =>
          row.querySelector(`.asset-view__severity--${severity.toLowerCase()}`),
        ),
      ).toBe(true)
      expect(view.querySelector('.asset-view__severity-summary a')?.textContent).toBe(
        'All severities32',
      )
      if (severity === 'MEDIUM')
        expect(view.textContent).toContain('Controller service interruption')
      if (severity === 'LOW') expect(rows(view)[0]?.textContent).toContain('LOW 0')
      const cleared = await follow(
        view.querySelector('.asset-view__security-findings .asset-view__section-heading a')!,
      )
      expect(
        cleared.querySelector('.asset-view__severity-summary [aria-current="page"]')?.textContent,
      ).toBe('All severities32')
    }
  })

  it('preserves the filter while paging and clamps stale or malformed page parameters', async () => {
    const first = await render({ severity: 'HIGH' })
    const next = first.querySelector('.asset-view__security-findings .asset-view__pagination a')!
    expect(next.getAttribute('href')).toContain('severity=HIGH&vulnerabilityPage=2')
    const second = await follow(next)
    expect(rows(second)).toHaveLength(3)
    expect(second.textContent).toContain('Showing 26–28 of 28 high open findings')
    expect(
      second.querySelector('.asset-view__security-findings h3 a')?.getAttribute('href'),
    ).toContain('/vulnerabilities?page=2#finding-')
    expect(rows(await follow(second.querySelector('.asset-view__pagination a')!))).toHaveLength(25)
    expect(rows(await render({ severity: 'HIGH', vulnerabilityPage: '9999' }))).toHaveLength(3)
    for (const page of ['-1', '1.5', 'Infinity', 'invalid']) {
      expect((await render({ severity: 'high', vulnerabilityPage: page })).textContent).toContain(
        'Showing 1–25 of 28 high open findings',
      )
    }
    expect((await render({ severity: 'invalid' })).textContent).toContain(
      'Showing 1–25 of 32 open findings',
    )
  })

  it('distinguishes an empty filter from no findings and missing assessment', async () => {
    panel.vulnerabilityFindings = [finding(1, 8)]
    const filtered = await render({ severity: 'LOW' })
    expect(rows(filtered)).toHaveLength(0)
    expect(filtered.querySelector('[role="status"]')?.textContent).toContain(
      'No low open findings. Select another severity or clear the filter.',
    )
    expect(descriptionRead).not.toHaveBeenCalled()
    panel.vulnerabilityFindings = []
    expect((await render()).textContent).toContain('No open vulnerability findings for this asset')
    props.doc!.vulnerabilityCount = null
    expect((await render()).textContent).toContain(
      'has not been evaluated against a usable vulnerability catalog',
    )
    expect((await render()).querySelector('.asset-view__review-queue h2')?.textContent).toBe(
      'Assessment unavailable',
    )
  })

  it('explains who can make review decisions in read-only scope', async () => {
    panel.potentialVulnerabilities = [
      { ...finding(40), match: { ...finding(40).match, reason: 'Uncertain product' } },
    ]
    expect((await render()).querySelector('.asset-view__review-queue')?.textContent).toContain(
      'a decision from someone with site write access',
    )
  })

  it('renders manual tag controls and safely formats the current tag snapshot', async () => {
    vi.mocked(getAuthorization).mockResolvedValue({ isAdmin: true, writableSiteIDs: [] } as never)
    const tagOptions = [
      {
        id: 'manual-tag',
        name: 'Safety',
        color: '#336699',
        group: { id: 'operations', name: 'Operations' },
      },
      {
        id: 'legacy-tag',
        name: 'Legacy',
        color: 'not-a-color',
        group: { id: 'operations', name: 'Operations' },
      },
    ]
    const find = vi.fn(async (args: { collection: string }) =>
      args.collection === 'tags' ? { docs: tagOptions } : { docs: [] },
    )
    const findByID = vi.fn(async () => ({
      tags: [
        { id: 'display-tag', name: 'Displayed tag', color: '#336699' },
        { id: 'fallback-name', color: 'invalid' },
        { id: null, name: 'Missing ID', color: '#336699' },
      ],
      manualTags: [{ id: 'manual-tag' }, null],
    }))
    props = {
      ...props,
      payload: { ...props.payload, find, findByID } as never,
    }

    const view = await render({ tab: 'overview' })

    expect(view.querySelector('[aria-label="Asset tags"]')?.textContent).toContain('Displayed tag')
    expect(view.querySelector('[aria-label="Asset tags"]')?.textContent).toContain('fallback-name')
    expect(view.querySelector('[aria-label="Asset tags"]')?.textContent).not.toContain('Missing ID')
    expect(view.textContent).toContain('Manage manual tags')
    expect(view.textContent).toContain('Operations')
    expect(view.textContent).toContain('Legacy')
    expect(view.querySelector<HTMLInputElement>('input[type="checkbox"]')?.checked).toBe(true)
    expect(findByID).toHaveBeenCalledWith(
      expect.objectContaining({
        collection: 'assets',
        select: { manualTags: true, tags: true },
        overrideAccess: false,
        req: props.initPageResult.req,
      }),
    )
    expect(find).toHaveBeenCalledWith(
      expect.objectContaining({
        collection: 'tags',
        where: { manual: { equals: true } },
        overrideAccess: false,
      }),
    )
  })
})
