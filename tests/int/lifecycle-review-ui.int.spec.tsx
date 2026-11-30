// @vitest-environment jsdom

import { act, type ReactNode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import ReviewForm from '../../src/components/LifecycleReviewView/ReviewForm'
import SitePicker from '../../src/components/LifecycleReviewView/SitePicker'
import LifecycleReviewNavLink from '../../src/components/LifecycleReviewNavLink'

const navigation = vi.hoisted(() => ({ pathname: '/admin/lifecycle-review' }))
vi.mock('next/navigation', () => ({ usePathname: () => navigation.pathname }))
vi.mock('next/link', () => ({
  default: ({ children, href }: { children: ReactNode; href: string }) => (
    <a href={href}>{children}</a>
  ),
}))

vi.mock('@payloadcms/ui', () => ({
  Banner: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  NavGroup: ({ children, label }: { children: ReactNode; label: string }) => (
    <nav aria-label={label}>{children}</nav>
  ),
  useConfig: () => ({ config: { routes: { admin: '/admin' } } }),
  Button: ({
    children,
    buttonStyle: _buttonStyle,
    margin: _margin,
    ...props
  }: {
    children: ReactNode
    buttonStyle?: string
    margin?: boolean
  }) => {
    void _buttonStyle
    void _margin
    return <button {...props}>{children}</button>
  },
  SelectInput: ({
    label,
    value,
    options,
    onChange,
    hasMany,
    readOnly,
  }: {
    label: string
    value?: string | string[]
    options: { label: string; value: string }[]
    onChange: (value: { value: string } | { value: string }[] | null) => void
    hasMany?: boolean
    readOnly?: boolean
  }) => (
    <label>
      {label}
      <select
        disabled={readOnly}
        value={hasMany ? ((value || []) as string[]) : value || ''}
        multiple={hasMany}
        onChange={(event) =>
          onChange(
            hasMany
              ? [...event.target.selectedOptions].map(({ value: selected }) => ({
                  value: selected,
                }))
              : { value: event.target.value },
          )
        }
      >
        <option value="">Select</option>
        {options.map(({ label: name, value: id }) => (
          <option key={id} value={id}>
            {name}
          </option>
        ))}
      </select>
    </label>
  ),
  TextInput: ({
    label,
    value,
    onChange,
    readOnly,
  }: {
    label: string
    value?: string
    onChange?: React.ChangeEventHandler<HTMLInputElement>
    readOnly?: boolean
  }) => (
    <label>
      {label}
      <input readOnly={readOnly} value={value} onChange={onChange} />
    </label>
  ),
  TextareaInput: ({
    label,
    value,
    onChange,
    readOnly,
  }: {
    label: string
    value?: string
    onChange?: React.ChangeEventHandler<HTMLTextAreaElement>
    readOnly?: boolean
  }) => (
    <label>
      {label}
      <textarea readOnly={readOnly} value={value} onChange={onChange} />
    </label>
  ),
}))

let root: Root
let container: HTMLDivElement
const row = {
  asset: {
    id: 'asset-1',
    name: 'Pump',
    site: 'site-1',
    updatedAt: '2026-11-28T10:00:00.000Z',
    manualTags: ['critical-1', 'other-1'],
    inventoryNotApplicable: [{ id: 'exception-1', field: 'deviceLogging', reason: 'No logging' }],
  },
  kind: 'physical',
  statuses: { criticality: 'recorded', deviceLogging: 'not-applicable' } as Record<string, string>,
  conflictingMappings: [],
  equivalents: {},
  endpoints: [],
  services: [],
}
const render = async (
  canEdit = true,
  current: typeof row = row,
  classes: { value: string; label: string }[] = [],
  criticalityTags = [
    { value: 'critical-1', label: 'Critical' },
    { value: 'critical-2', label: 'Important' },
  ],
  protocolOptions: { value: string; label: string }[] = [],
  next: string | null = '/admin/lifecycle-review?site=site-1&step=2',
  previous?: string,
) => {
  await act(async () => {
    root.render(
      <ReviewForm
        admin="/admin"
        api="/api"
        canEdit={canEdit}
        classes={classes}
        criticalityTags={criticalityTags}
        current={current as never}
        fields={[
          { value: 'criticality', label: 'Criticality' },
          { value: 'deviceLogging', label: 'Device logging' },
        ]}
        next={next || undefined}
        position={1}
        previous={previous}
        protocolOptions={protocolOptions}
        qualityURL="/admin/inventory-quality?site=site-1"
        total={2}
      />,
    )
  })
}

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
})

afterEach(async () => {
  await act(async () => root.unmount())
  container.remove()
  vi.unstubAllGlobals()
  navigation.pathname = '/admin/lifecycle-review'
})

describe('lifecycle review form', () => {
  it('keeps unrelated tags and exception IDs when changing a criticality tag', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render()
    const criticality = [...container.querySelectorAll('select')].find((select) =>
      select.parentElement?.textContent?.includes('Criticality'),
    )!
    await act(async () => {
      criticality.value = 'critical-2'
      criticality.dispatchEvent(new Event('change', { bubbles: true }))
    })
    const button = [...container.querySelectorAll('button')].find(
      (item) => item.textContent === 'Save changes',
    )!
    await act(async () => button.click())
    expect(fetch).toHaveBeenCalledWith(
      '/api/assets/asset-1/inventory-review',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: {},
          criticality: 'critical-2',
        }),
      }),
    )
    expect(container.textContent).toContain('Save failed')
  })

  it('does not show write actions to a site reader', async () => {
    await render(false)
    expect(container.textContent).toContain('cannot edit records')
    expect(container.textContent).not.toContain('Save changes')
  })

  it('stops when the record changed since opening it', async () => {
    const fetch = vi.fn(async () => ({
      ok: false,
      json: async () => ({ message: 'This record changed. Reload it before saving.' }),
    }))
    vi.stubGlobal('fetch', fetch)
    await render()
    const logging = [...container.querySelectorAll('textarea')].find((item) =>
      item.parentElement?.textContent?.includes('Device logging'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(
        logging,
        'Local syslog',
      )
      logging.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(container.textContent).toContain('changed. Reload it')
  })

  it('requires evidence before saving a review and preserves an exception ID when edited', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render()
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save review and next')!
        .click(),
    )
    expect(container.textContent).toContain('Enter the review date, reviewer, evidence')
    expect(fetch).not.toHaveBeenCalled()

    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Edit not-applicable reason')!
        .click(),
    )
    const reason = [...container.querySelectorAll('input')].find((item) =>
      item.parentElement?.textContent?.includes('reason not applicable'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
        reason,
        'Documented in register',
      )
      reason.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/assets/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: {
            inventoryNotApplicable: [
              { id: 'exception-1', field: 'deviceLogging', reason: 'Documented in register' },
            ],
          },
        }),
      }),
    )
  })

  it('can confirm an existing default class as a human assignment', async () => {
    const fetch = vi.fn(async () => ({
      ok: false,
      json: async () => ({ message: 'Confirmation failed' }),
    }))
    vi.stubGlobal('fetch', fetch)
    await render(
      true,
      {
        ...row,
        asset: { ...row.asset, assetClass: 'class-1' } as never,
        statuses: { ...row.statuses, assetClass: 'missing' },
      },
      [{ value: 'class-1', label: 'Pump' }],
    )
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Confirm this asset class')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/assets/asset-1/confirm-class?updatedAt=2026-11-28T10%3A00%3A00.000Z',
      {
        method: 'POST',
        credentials: 'same-origin',
      },
    )
    expect(container.textContent).toContain('Confirmation failed')
  })

  it('edits virtual-system services in the review without changing other fields', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(true, {
      ...row,
      kind: 'virtual',
      asset: {
        ...row.asset,
        services: [{ id: 'service-1', transport: 'tcp', port: 443, protocol: 'HTTPS' }],
      } as never,
      services: [{ id: 'service-1', transport: 'tcp', port: 443, protocol: 'HTTPS' }] as never,
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Add service')!
        .click(),
    )
    expect(container.querySelectorAll('.lifecycle-review__service')).toHaveLength(2)
    const added = container
      .querySelectorAll('.lifecycle-review__service')[1]
      .querySelector<HTMLInputElement>('input[required]')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
        added,
        'Modbus',
      )
      added.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/virtual-systems/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: {
            services: [
              { id: 'service-1', transport: 'tcp', port: 443, protocol: 'HTTPS' },
              { transport: 'tcp', protocol: 'Modbus' },
            ],
          },
        }),
      }),
    )
  })

  it('shows endpoint evidence, mapped conflicts, and preserves unsaved changes on navigation', async () => {
    await render(true, {
      ...row,
      endpoints: [
        {
          id: 'endpoint-1',
          macAddress: 'AA:BB:CC:DD:EE:FF',
          addresses: [{ address: '192.0.2.10' }],
        },
      ] as never,
      services: [{ id: 'binding-1', transport: 'tcp', port: 502, protocol: 'Modbus' }] as never,
      equivalents: { hostname: 'Mapped hostname' },
      conflictingMappings: ['Hostname'] as never,
      statuses: { ...row.statuses, hostname: 'conflict', deviceLogging: 'missing' },
    })
    expect(
      container.querySelector('a[href="/admin/collections/network-endpoints/endpoint-1"]'),
    ).not.toBeNull()
    expect(
      container.querySelector('a[href="/admin/collections/service-bindings/binding-1"]'),
    ).not.toBeNull()
    expect(container.textContent).toContain('Mapped custom values disagree')
    expect(container.textContent).toContain('Mapped hostname')
    const logging = [...container.querySelectorAll('textarea')].find((item) =>
      item.parentElement?.textContent?.includes('Device logging'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(
        logging,
        'Local log',
      )
      logging.dispatchEvent(new Event('input', { bubbles: true }))
    })
    const confirm = vi.fn(() => false)
    vi.stubGlobal('confirm', confirm)
    const link = [...container.querySelectorAll('a')].find(
      (item) => item.textContent === 'Skip to next asset',
    )!
    const click = new MouseEvent('click', { bubbles: true, cancelable: true })
    await act(async () => link.dispatchEvent(click))
    expect(confirm).toHaveBeenCalledOnce()
    expect(click.defaultPrevented).toBe(true)
    expect(container.textContent).toContain('Unsaved changes')
  })

  it('edits and removes virtual services without touching physical bindings', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(true, {
      ...row,
      kind: 'virtual',
      asset: {
        ...row.asset,
        services: [{ id: 'service-1', transport: 'tcp', port: 443, protocol: 'HTTPS' }],
      } as never,
    })
    const service = container.querySelector('.lifecycle-review__service')!
    const transport = service.querySelector('select')!
    await act(async () => {
      transport.value = 'udp'
      transport.dispatchEvent(new Event('change', { bubbles: true }))
    })
    const port = service.querySelector('input[type=number]')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(port, '161')
      port.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Remove service')!
        .click(),
    )
    expect(container.textContent).toContain('No services documented')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/virtual-systems/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({ updatedAt: row.asset.updatedAt, changes: { services: [] } }),
      }),
    )
  })

  it('requires a reason for an exception and keeps the review date fields editable', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render()
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Edit not-applicable reason')!
        .click(),
    )
    const reason = [...container.querySelectorAll('input')].find((item) =>
      item.parentElement?.textContent?.includes('reason not applicable'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(reason, ' ')
      reason.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(container.textContent).toContain('Enter a reason')
    expect(fetch).not.toHaveBeenCalled()

    const reviewedAt = container.querySelector<HTMLInputElement>('#review-inventoryReviewedAt')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
        reviewedAt,
        '2026-11-29',
      )
      reviewedAt.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(reviewedAt.value).toBe('2026-11-29')
  })

  it('clears only the chosen criticality and shows conflicting tag assignments', async () => {
    const fetch = vi.fn(async () => ({
      ok: false,
      json: async () => ({ message: 'Invalid selection' }),
    }))
    vi.stubGlobal('fetch', fetch)
    await render(true, {
      ...row,
      asset: { ...row.asset, manualTags: ['critical-1', 'critical-2', 'other-1'] },
      statuses: { ...row.statuses, criticality: 'conflict' },
    })
    expect(container.textContent).toContain('Multiple criticality tags are assigned')
    const criticality = [...container.querySelectorAll('select')].find((item) =>
      item.parentElement?.textContent?.includes('Criticality'),
    )!
    await act(async () => {
      criticality.value = ''
      criticality.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/assets/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({ updatedAt: row.asset.updatedAt, changes: {}, criticality: null }),
      }),
    )
    expect(container.textContent).toContain('Invalid selection')
  })

  it('shows no criticality control when tags are not configured and protects reader services', async () => {
    await render(
      false,
      {
        ...row,
        kind: 'virtual',
        asset: { ...row.asset, services: [{ transport: 'tcp', protocol: 'HTTPS' }] } as never,
        statuses: { ...row.statuses, assetClass: 'missing' },
      },
      [],
      [],
    )
    expect(
      [...container.querySelectorAll('select')].find((item) =>
        item.parentElement?.textContent?.includes('Criticality'),
      )?.disabled,
    ).toBe(true)
    expect(
      container.querySelector('.lifecycle-review__service input')?.hasAttribute('disabled'),
    ).toBe(true)
    expect(container.textContent).not.toContain('Add service')
    expect(container.textContent).not.toContain('Confirm this asset class')
  })

  it('can remove a not-applicable reason after checking a documented value', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render()
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Edit not-applicable reason')!
        .click(),
    )
    const reason = [...container.querySelectorAll('input')].find((item) =>
      item.parentElement?.textContent?.includes('reason not applicable'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(reason, '')
      reason.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/assets/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: { inventoryNotApplicable: [] },
        }),
      }),
    )
  })

  it('saves edited ordinary fields and service details without replacing unrelated data', async () => {
    const fetch = vi.fn(async () => ({
      ok: false,
      json: async () => ({ message: 'Check the values' }),
    }))
    vi.stubGlobal('fetch', fetch)
    await render(
      true,
      {
        ...row,
        kind: 'virtual',
        asset: {
          ...row.asset,
          assetClass: 'class-1',
          services: [{ id: 'service-1', transport: 'tcp', protocol: 'HTTPS' }],
        } as never,
      },
      [
        { label: 'Pump', value: 'class-1' },
        { label: 'Controller', value: 'class-2' },
      ],
      [{ value: 'critical-1', label: 'Critical' }],
      [{ value: 'modbus', label: 'Modbus' }],
    )
    const selects = [...container.querySelectorAll('select')]
    const assetClass = selects.find((item) =>
      item.parentElement?.textContent?.includes('Asset role / type'),
    )!
    await act(async () => {
      assetClass.value = 'class-2'
      assetClass.dispatchEvent(new Event('change', { bubbles: true }))
    })
    const protocols = container.querySelector('select[multiple]')!
    await act(async () => {
      ;(protocols.querySelector('option[value=modbus]') as HTMLOptionElement).selected = true
      protocols.dispatchEvent(new Event('change', { bubbles: true }))
    })
    const manufacturer = [...container.querySelectorAll('input')].find((item) =>
      item.parentElement?.textContent?.includes('Manufacturer'),
    )!
    const service = container.querySelector('.lifecycle-review__service')!
    const address = [...service.querySelectorAll('input')].at(-1)!
    const port = service.querySelector<HTMLInputElement>('input[type=number]')!
    await act(async () => {
      for (const [input, value] of [
        [manufacturer, 'New vendor'],
        [address, '192.0.2.20'],
        [port, '502'],
      ] as const) {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
          input,
          value,
        )
        input.dispatchEvent(new Event('input', { bubbles: true }))
      }
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/virtual-systems/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: {
            assetClass: 'class-2',
            vendor: 'New vendor',
            protocols: ['modbus'],
            services: [
              {
                id: 'service-1',
                transport: 'tcp',
                protocol: 'HTTPS',
                address: '192.0.2.20',
                port: 502,
              },
            ],
          },
        }),
      }),
    )
    expect(container.textContent).toContain('Check the values')
  })

  it('selects an accessible site and highlights the active review navigation', async () => {
    await act(async () =>
      root.render(
        <SitePicker
          action="/admin/lifecycle-review"
          sites={[{ label: 'Plant', value: 'site-1' }]}
        />,
      ),
    )
    expect(container.querySelector<HTMLButtonElement>('button')?.disabled).toBe(true)
    const select = container.querySelector('select')!
    await act(async () => {
      select.value = 'site-1'
      select.dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(container.querySelector<HTMLInputElement>('input[name=site]')?.value).toBe('site-1')
    expect(container.querySelector<HTMLButtonElement>('button')?.disabled).toBe(false)
    await act(async () =>
      root.render(
        <SitePicker
          action="/admin/lifecycle-review"
          selected="site-1"
          sites={[{ label: 'Plant', value: 'site-1' }]}
        />,
      ),
    )
    expect(container.textContent).toContain('Change site')

    await act(async () => root.render(<LifecycleReviewNavLink />))
    expect(container.querySelector('nav[aria-label=Review] a')?.getAttribute('href')).toBe(
      '/admin/lifecycle-review',
    )
    expect(container.querySelector('.nav__link-indicator')).not.toBeNull()
    navigation.pathname = '/admin/assets'
    await act(async () => root.render(<LifecycleReviewNavLink />))
    expect(container.querySelector('.nav__link-indicator')).toBeNull()
  })

  it('saves a completed human review and navigates to the next record', async () => {
    const fetch = vi.fn(async () => ({ ok: true, json: async () => ({ saved: true }) }))
    vi.stubGlobal('fetch', fetch)
    await render()
    for (const [id, value] of [
      ['inventoryReviewedAt', '2026-11-29'],
      ['inventoryReviewedBy', 'Site engineer'],
      ['inventoryReviewDue', '2027-11-29'],
    ]) {
      const input = container.querySelector<HTMLInputElement>(`#review-${id}`)!
      await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
          input,
          value,
        )
        input.dispatchEvent(new Event('input', { bubbles: true }))
      })
    }
    const evidence = [...container.querySelectorAll('textarea')].find((item) =>
      item.parentElement?.textContent?.includes('Inventory review evidence'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(
        evidence,
        'Walkdown register',
      )
      evidence.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save review and next')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/assets/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: {
            inventoryReviewedAt: '2026-11-29',
            inventoryReviewedBy: 'Site engineer',
            inventoryReviewNotes: 'Walkdown register',
            inventoryReviewDue: '2027-11-29',
          },
        }),
      }),
    )
  })

  it('shows the end-of-site action and records an unchanged review', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(
      true,
      {
        ...row,
        asset: {
          ...row.asset,
          inventoryReviewedAt: '2026-11-29T00:00:00.000Z',
          inventoryReviewedBy: 'Site engineer',
          inventoryReviewDue: '2027-11-29T00:00:00.000Z',
          inventoryReviewNotes: 'Walkdown register',
        } as never,
      },
      [],
      undefined,
      [],
      null,
    )
    expect(container.textContent).toContain('End of site list')
    expect(container.textContent).toContain('Save review')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save review')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/assets/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: {
            inventoryReviewedAt: '2026-11-29',
            inventoryReviewedBy: 'Site engineer',
            inventoryReviewNotes: 'Walkdown register',
            inventoryReviewDue: '2027-11-29',
          },
        }),
      }),
    )
    expect(container.querySelector('a[href="/admin/inventory-quality?site=site-1"]')).not.toBeNull()
  })

  it('shows missing inventory clearly when a record has no optional values', async () => {
    await render(true, {
      ...row,
      asset: {
        id: 'asset-1',
        name: 'New instrument',
        updatedAt: row.asset.updatedAt,
        site: 'site-1',
      } as never,
      statuses: { criticality: 'missing', deviceLogging: 'conflict', assetClass: 'missing' },
      conflictingMappings: ['Device logging'] as never,
      services: [],
      endpoints: [],
    })
    expect(container.textContent).toContain('2 fields need attention')
    expect(container.textContent).toContain('No current service bindings')
    expect(container.textContent).toContain('The suggested class is not yet a human assignment')
    expect(container.textContent).toContain('Conflicting values')
    const mark = [...container.querySelectorAll('button')].find(
      (item) => item.textContent === 'Mark not applicable',
    )!
    await act(async () => mark.click())
    expect(container.textContent).toContain('reason not applicable')
  })

  it('keeps user edits when the server reports permission errors or a network failure', async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({ errors: [{ message: 'Permission revoked' }] }),
      })
      .mockRejectedValueOnce('offline')
    vi.stubGlobal('fetch', fetch)
    await render()
    const logging = [...container.querySelectorAll('textarea')].find((item) =>
      item.parentElement?.textContent?.includes('Device logging'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(
        logging,
        'Local syslog',
      )
      logging.dispatchEvent(new Event('input', { bubbles: true }))
    })
    const save = [...container.querySelectorAll('button')].find(
      (item) => item.textContent === 'Save changes',
    )!
    await act(async () => save.click())
    expect(container.textContent).toContain('Permission revoked')
    await act(async () => save.click())
    expect(container.textContent).toContain('Could not save this record')
    expect(logging.value).toBe('Local syslog')
    const warn = new Event('beforeunload', { cancelable: true })
    window.dispatchEvent(warn)
    expect(warn.defaultPrevented).toBe(true)
  })

  it('clears a virtual-system service port and records an empty address', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(true, {
      ...row,
      kind: 'virtual',
      asset: {
        ...row.asset,
        services: [
          {
            id: 'service-1',
            transport: 'ethernet',
            port: 502,
            protocol: 'PROFINET',
            address: '192.0.2.11',
          },
        ],
      } as never,
    })
    const service = container.querySelector('.lifecycle-review__service')!
    for (const input of [
      service.querySelector<HTMLInputElement>('input[type=number]')!,
      [...service.querySelectorAll('input')].at(-1)!,
    ]) {
      await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, '')
        input.dispatchEvent(new Event('input', { bubbles: true }))
      })
    }
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/virtual-systems/asset-1/inventory-review',
      expect.objectContaining({
        body: JSON.stringify({
          updatedAt: row.asset.updatedAt,
          changes: {
            services: [
              {
                id: 'service-1',
                transport: 'ethernet',
                port: null,
                protocol: 'PROFINET',
                address: '',
              },
            ],
          },
        }),
      }),
    )
  })

  it('keeps relationship values and a previous-step link in a populated record', async () => {
    await render(
      true,
      {
        ...row,
        asset: {
          ...row.asset,
          assetClass: { id: 'class-1' },
          manualTags: [{ id: 'critical-1' }, { id: 'other-1' }],
          inventoryNotApplicable: undefined,
        } as never,
        statuses: { criticality: 'recorded', deviceLogging: 'missing', assetClass: 'missing' },
        endpoints: [{ id: 'endpoint-1', macAddress: '', addresses: [] }] as never,
        services: [{ id: 'binding-1', transport: 'tcp', protocol: 'Other' }] as never,
      },
      [{ value: 'class-1', label: 'Pump' }],
      undefined,
      [],
      null,
      '/admin/lifecycle-review?site=site-1&step=1',
    )
    expect(
      container.querySelector('a[href="/admin/lifecycle-review?site=site-1&step=1"]')?.textContent,
    ).toBe('Previous asset')
    expect(container.textContent).toContain('No MAC')
    expect(container.textContent).toContain('No address')
    expect(container.textContent).toContain('1 field needs attention')
    expect(container.textContent).toContain('Confirm this asset class')
    const manufacturer = [...container.querySelectorAll('input')].find((item) =>
      item.parentElement?.textContent?.includes('Manufacturer'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(
        manufacturer,
        'Siemens',
      )
      manufacturer.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(container.textContent).toContain('Save your other changes before confirming')
  })

  it('offers virtual-system service creation when none are documented', async () => {
    await render(true, {
      ...row,
      kind: 'virtual',
      asset: {
        ...row.asset,
        manualTags: undefined,
        services: undefined,
        inventoryNotApplicable: undefined,
      } as never,
      services: [],
      statuses: { criticality: 'missing', deviceLogging: 'missing' },
    })
    expect(container.textContent).toContain('No services documented')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Add service')!
        .click(),
    )
    expect(container.querySelector('.lifecycle-review__service input[required]')).not.toBeNull()
    expect(container.textContent).toContain('2 fields need attention')
  })

  it('records another review before continuing from a previously reviewed record', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(true, {
      ...row,
      asset: {
        ...row.asset,
        inventoryReviewedAt: '2026-11-29T00:00:00.000Z',
        inventoryReviewedBy: 'Site engineer',
        inventoryReviewDue: '2027-11-29T00:00:00.000Z',
        inventoryReviewNotes: 'Walkdown register',
      } as never,
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save review and next')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledOnce()
    expect(container.textContent).toContain('Save failed')
  })

  it('reports an unstructured save error without clearing the edits', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: false, json: async () => ({}) })),
    )
    await render()
    const logging = [...container.querySelectorAll('textarea')].find((item) =>
      item.parentElement?.textContent?.includes('Device logging'),
    )!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(
        logging,
        'Local syslog',
      )
      logging.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(container.textContent).toContain('Could not save this record')
    expect(logging.value).toBe('Local syslog')
  })
})
