// @vitest-environment jsdom

import { act, type ReactNode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Link from 'next/link'
import ReviewForm from '../../src/components/LifecycleReviewView/ReviewForm'
import SitePicker from '../../src/components/LifecycleReviewView/SitePicker'
import LifecycleReviewNavLink from '../../src/components/LifecycleReviewNavLink'
import { NavGroup } from '../../node_modules/@payloadcms/ui/dist/elements/NavGroup/index.js'

const navigation = vi.hoisted(() => ({ pathname: '/admin/lifecycle-review' }))
vi.mock('next/navigation', () => ({ usePathname: () => navigation.pathname }))
vi.mock('next/link', () => ({
  default: ({
    children,
    className,
    href,
    'aria-current': ariaCurrent,
  }: {
    children: ReactNode
    className?: string
    href: string
    'aria-current'?: 'page'
  }) => (
    <a aria-current={ariaCurrent} className={className} href={href}>
      {children}
    </a>
  ),
}))

vi.mock('@payloadcms/ui', async () => ({
  ReactSelect: (
    await import('../../node_modules/@payloadcms/ui/dist/elements/ReactSelect/index.js')
  ).ReactSelect,
  Banner: ({ children }: { children: ReactNode }) => <div>{children}</div>,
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
  classes: { value: string; label: string; isOther?: boolean }[] = [],
  criticalityTags = [
    { value: 'critical-1', label: 'Critical' },
    { value: 'critical-2', label: 'Important' },
  ],
  protocolOptions: { value: string; label: string }[] = [],
  next: string | null = '/admin/lifecycle-review?site=site-1&step=2',
  previous?: string,
  protocolSuggestions: { value: string; label: string }[] = [],
) => {
  await act(async () => {
    root.render(
      <ReviewForm
        admin="/admin"
        api="/api"
        canEdit={canEdit}
        canCreateRules={true}
        accountOptions={[{ value: 'Operator', label: 'Operator' }]}
        reviewer="Test reviewer"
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
        protocolSuggestions={protocolSuggestions}
        qualityURL="/admin/inventory-quality?site=site-1"
        total={2}
      />,
    )
  })
}

const stubLocation = () => {
  const reload = vi.fn()
  const assign = vi.fn()
  const currentWindow = window
  vi.stubGlobal(
    'window',
    new Proxy(currentWindow, {
      get(target, property) {
        if (property === 'location') return { reload, assign }
        const value = Reflect.get(target, property, target)
        return typeof value === 'function' ? value.bind(target) : value
      },
    }),
  )
  return { reload, assign }
}

beforeEach(() => {
  vi.stubGlobal(
    'IntersectionObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
})

const typeSuggestion = async (name: string, value: string, commit = false) => {
  const input = container.querySelector<HTMLInputElement>(`#review-${name}`)!
  await act(async () => input.focus())
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
  if (commit)
    await act(async () =>
      input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })),
    )
}

const chooseSuggestion = async (name: string, label: string) => {
  const input = container.querySelector<HTMLInputElement>(`#review-${name}`)!
  await act(async () => {
    input.focus()
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))
  })
  const option = [...container.querySelectorAll<HTMLElement>('[role="option"]')].find(
    (option) => option.textContent === label,
  )
  expect(option, `${label} offered by ${name}`).toBeDefined()
  await act(async () => option!.click())
}

afterEach(async () => {
  await act(async () => root.unmount())
  container.remove()
  vi.unstubAllGlobals()
  navigation.pathname = '/admin/lifecycle-review'
})

describe('lifecycle review form', () => {
  it('prefills review details and offers site-scoped accounts and field suggestions', async () => {
    await render(
      true,
      {
        ...row,
        asset: {
          ...row.asset,
          firmwareVersion: '1.0',
          inventoryReviewedAt: '2025-01-01T00:00:00.000Z',
          inventoryReviewedBy: 'Previous reviewer',
        } as never,
      },
      [],
      [],
      [{ value: 'Modbus', label: 'Modbus' }],
    )
    expect(container.textContent).toContain('Asset number / tag')
    expect(container.querySelector<HTMLInputElement>('#review-inventoryReviewedBy')?.value).toBe(
      'Test reviewer',
    )
    expect(container.querySelector<HTMLInputElement>('#review-inventoryReviewedAt')?.value).toBe(
      new Date().toLocaleDateString('en-CA'),
    )
    expect(container.querySelector('[role="listbox"]')).toBeNull()
    await chooseSuggestion('deviceAccounts', 'Operator')
    await chooseSuggestion('operatingSystem', 'Proprietary firmware')
    await chooseSuggestion('supportedProtocols', 'Modbus')
    await chooseSuggestion('deviceLogging', 'Central/SIEM')
    await chooseSuggestion('inventoryReviewNotes', 'Walkdown')
    expect(container.textContent).not.toContain('Recommend')
    expect(container.textContent).not.toContain('Add communication protocol')
  })

  it('asks before adding a class rule and saves the class without one when declined', async () => {
    const confirm = vi.fn(() => false)
    vi.stubGlobal('confirm', confirm)
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(
      true,
      {
        ...row,
        asset: { ...row.asset, assetClass: 'other', vendor: 'Acme', model: 'Pump' } as never,
      },
      [
        { value: 'other', label: 'Other', isOther: true },
        { value: 'pump', label: 'Pump' },
      ],
    )
    const classSelect = [...container.querySelectorAll('select')].find((select) =>
      select.parentElement?.textContent?.includes('Asset role / type'),
    )!
    await act(async () => {
      classSelect.value = 'pump'
      classSelect.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('manufacturer "Acme"'))
    const body = JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body)
    expect(body.changes.assetClass).toBe('pump')
    expect(body.createRule).toBeUndefined()
  })

  it('includes an explicitly accepted class rule in the review save', async () => {
    vi.stubGlobal(
      'confirm',
      vi.fn(() => true),
    )
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(
      true,
      {
        ...row,
        asset: { ...row.asset, assetClass: 'other', vendor: 'Acme', model: 'Pump' } as never,
      },
      [
        { value: 'other', label: 'Other', isOther: true },
        { value: 'pump', label: 'Pump' },
      ],
    )
    const select = [...container.querySelectorAll('select')].find((item) =>
      item.parentElement?.textContent?.includes('Asset role / type'),
    )!
    await act(async () => {
      select.value = 'pump'
      select.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    expect(
      JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body).createRule,
    ).toBe(true)
  })

  it('adds a new protocol to the supported-protocol suggestions', async () => {
    await render(true, row, [], [], [{ value: 'Modbus', label: 'Modbus' }])
    await typeSuggestion('supportedProtocols', 'PROFINET', true)
    await act(async () =>
      container
        .querySelector('#review-supportedProtocols')!
        .closest('.field-type')!
        .querySelector('.clear-indicator')!
        .dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })),
    )
    await chooseSuggestion('supportedProtocols', 'PROFINET')
    await chooseSuggestion('supportedProtocols', 'Modbus')
    expect(
      container.querySelector('#review-supportedProtocols')!.closest('.field-type')?.textContent,
    ).toContain('PROFINET')
    await chooseSuggestion('deviceLogging', 'Central/SIEM')
    expect(
      container
        .querySelector('#review-deviceLogging')!
        .closest('.field-type')!
        .querySelector('.react-select--single-value')?.textContent,
    ).toBe('Central/SIEM')
    await chooseSuggestion('inventoryReviewNotes', 'Drawing')
    expect(
      container.querySelector('#review-inventoryReviewNotes')!.closest('.field-type')?.textContent,
    ).toContain('Drawing')
  })

  it('combines site protocol suggestions without duplicating configured options', async () => {
    await render(true, row, [], [], [{ value: 'Modbus', label: 'Modbus' }], undefined, undefined, [
      { value: 'Modbus', label: 'Modbus' },
      { value: 'DNP3', label: 'DNP3' },
    ])
    await chooseSuggestion('supportedProtocols', 'DNP3')
    await typeSuggestion('supportedProtocols', 'Modbus')
    expect(
      [...container.querySelectorAll('[role="option"]')].filter(
        (option) => option.textContent === 'Modbus',
      ),
    ).toHaveLength(1)
  })

  it('ignores incomplete and duplicate protocol entries', async () => {
    await render(true, row, [], [], [{ value: 'Modbus', label: 'Modbus' }])
    const input = container.querySelector<HTMLInputElement>('#review-supportedProtocols')!
    await typeSuggestion('supportedProtocols', 'ignored')
    await act(async () => {
      input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    })
    expect(container.querySelector('[role="listbox"]')).toBeNull()
    for (const value of [' ', 'Modbus', 'modbus', 'PROFINET', 'PROFINET']) {
      await typeSuggestion('supportedProtocols', value, true)
    }
    await act(async () =>
      input
        .closest('.field-type')!
        .querySelector('.clear-indicator')!
        .dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })),
    )
    await act(async () =>
      container.querySelector<HTMLInputElement>('#review-supportedProtocols')!.focus(),
    )
    const labels = [...container.querySelectorAll('[role="option"]')].map(
      (item) => item.textContent,
    )
    expect(labels.filter((value) => value === 'PROFINET')).toHaveLength(1)
    expect(labels.filter((value) => value === 'Modbus')).toHaveLength(1)
  })

  it('keeps prefilled review dates out of an ordinary unchanged save', async () => {
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await render()
    await act(async () =>
      container
        .querySelector('form')!
        .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })),
    )
    expect(container.textContent).toContain('No changes to save.')
    expect(fetch).not.toHaveBeenCalled()
  })

  it('shows useful feedback for structured and unexpected save failures', async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({ errors: [{ message: 'Check this field.' }] }),
      })
      .mockResolvedValueOnce({ ok: false, json: async () => ({}) })
      .mockRejectedValueOnce('Connection lost')
    vi.stubGlobal('fetch', fetch)
    await render()
    await typeSuggestion('deviceLogging', 'Local')
    for (const feedback of [
      'Check this field.',
      'Could not save this record.',
      'Could not save this record.',
    ]) {
      await act(async () =>
        [...container.querySelectorAll('button')]
          .find((button) => button.textContent === 'Save changes')!
          .click(),
      )
      expect(container.textContent).toContain(feedback)
    }
    expect(fetch).toHaveBeenCalledTimes(3)
  })

  it('records account choices and a supported protocol without replacing prior evidence', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(
      true,
      {
        ...row,
        asset: {
          ...row.asset,
          supportedProtocols: 'Existing evidence',
          deviceAccounts: 'Observer',
        } as never,
      },
      [],
      [],
      [{ value: 'Modbus', label: 'Modbus' }],
    )
    await chooseSuggestion('deviceAccounts', 'Operator')
    await chooseSuggestion('supportedProtocols', 'Modbus')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    const body = JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body)
    expect(body.changes).toMatchObject({
      deviceAccounts: 'Observer\nOperator',
      supportedProtocols: 'Existing evidence\nModbus',
    })
    expect(body.changes).not.toHaveProperty('inventoryReviewedAt')
  })

  it('shows an empty checklist when every priority field is recorded', async () => {
    await render(true, {
      ...row,
      asset: { ...row.asset, inventoryNotApplicable: [] } as never,
      statuses: { criticality: 'recorded', deviceLogging: 'recorded' },
    })
    expect(container.textContent).toContain('Nothing to resolve.')
  })

  it('can close an open exception editor', async () => {
    await render(true, {
      ...row,
      asset: {
        ...row.asset,
        inventoryNotApplicable: [{ field: 'deviceLogging', reason: 'Policy' }],
      } as never,
      statuses: { criticality: 'recorded', deviceLogging: 'recorded' },
    })
    const toggle = [...container.querySelectorAll('button')].find((button) =>
      button.textContent?.includes('Edit not-applicable reason'),
    )!
    await act(async () => toggle.click())
    expect(container.textContent).toContain('reason not applicable')
    await act(async () => toggle.click())
    expect(container.textContent).not.toContain('reason not applicable')
  })

  it.each([
    { previous: 'existing', target: 'pump', vendor: 'Acme', model: 'Pump' },
    { previous: 'other', target: 'pump', vendor: '', model: 'Pump' },
    { previous: 'other', target: 'pump', vendor: 'Acme', model: '' },
    { previous: '', target: 'other', vendor: 'Acme', model: 'Pump' },
  ])(
    'does not propose a class rule without a qualifying change (%o)',
    async ({ previous, target, vendor, model }) => {
      const confirm = vi.fn(() => false)
      vi.stubGlobal('confirm', confirm)
      const fetch = vi.fn(async () => ({
        ok: false,
        json: async () => ({ message: 'Save failed' }),
      }))
      vi.stubGlobal('fetch', fetch)
      await render(
        true,
        {
          ...row,
          asset: { ...row.asset, assetClass: previous, vendor, model } as never,
        },
        [
          { value: 'other', label: 'Other', isOther: true },
          { value: 'existing', label: 'Existing' },
          { value: 'pump', label: 'Pump' },
        ],
      )
      const select = [...container.querySelectorAll('select')].find((item) =>
        item.parentElement?.textContent?.includes('Asset role / type'),
      )!
      await act(async () => {
        select.value = target
        select.dispatchEvent(new Event('change', { bubbles: true }))
      })
      await act(async () =>
        [...container.querySelectorAll('button')]
          .find((button) => button.textContent === 'Save changes')!
          .click(),
      )
      expect(confirm).not.toHaveBeenCalled()
      expect(
        JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body)
          .createRule,
      ).toBeUndefined()
    },
  )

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
    await render(false, {
      ...row,
      asset: { ...row.asset, operatingSystem: 'Linux', deviceLogging: 'Central/SIEM' } as never,
    })
    expect(container.textContent).toContain('cannot edit records')
    expect(container.textContent).not.toContain('Save changes')
    for (const input of container.querySelectorAll<HTMLInputElement>('[role="combobox"]')) {
      expect(input.disabled).toBe(true)
    }
    for (const [name, value] of [
      ['operatingSystem', 'Linux'],
      ['deviceLogging', 'Central/SIEM'],
    ]) {
      const displayed = container
        .querySelector(`#review-${name}`)!
        .closest('.field-type')!
        .querySelector('.react-select--single-value')!
      expect(displayed.textContent).toBe(value)
      expect(window.getComputedStyle(displayed).visibility).not.toBe('hidden')
    }
  })

  it('selects the highlighted suggestion with Enter and lets Tab leave without adding a fragment', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render()
    await typeSuggestion('deviceAccounts', 'Ope')
    const input = container.querySelector<HTMLInputElement>('#review-deviceAccounts')!
    await act(async () =>
      input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true })),
    )
    expect(container.querySelector('.rs__option--is-focused')?.textContent).toBe('Operator')
    await act(async () =>
      input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })),
    )
    await typeSuggestion('deviceAccounts', 'incomplete')
    const tab = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true })
    await act(async () => input.dispatchEvent(tab))
    expect(tab.defaultPrevented).toBe(false)
    await act(async () =>
      container.querySelector<HTMLInputElement>('#review-inventoryReviewedBy')!.focus(),
    )
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    expect(
      JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body).changes
        .deviceAccounts,
    ).toBe('Operator')
  })

  it('keeps free text on blur and supports keyboard clearing in suggestion fields', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render()
    await typeSuggestion('operatingSystem', 'Vendor OS 4.2')
    await typeSuggestion('deviceLogging', 'Local log, copied weekly')
    await typeSuggestion('deviceAccounts', 'Maintenance team', true)
    const logging = container.querySelector<HTMLInputElement>('#review-deviceLogging')!
    await act(async () => logging.focus())
    await act(async () => {
      logging.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    })
    expect(logging.getAttribute('aria-expanded')).toBe('false')
    await act(async () => logging.blur())
    expect(
      logging.closest('.field-type')!.querySelector('.react-select--single-value')?.textContent,
    ).toBe('Local log, copied weekly')
    const os = container.querySelector('#review-operatingSystem')!.closest('.field-type')!
    await act(async () =>
      os
        .querySelector('.clear-indicator')!
        .dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })),
    )
    expect(container.querySelector<HTMLInputElement>('#review-operatingSystem')?.value).toBe('')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    expect(
      JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body).changes,
    ).toEqual({
      deviceLogging: 'Local log, copied weekly',
      deviceAccounts: 'Maintenance team',
    })
  })

  it('keeps a populated single field empty after deleting its text and blurring', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(true, { ...row, asset: { ...row.asset, deviceLogging: 'Local' } as never })
    await typeSuggestion('deviceLogging', '')
    const input = container.querySelector<HTMLInputElement>('#review-deviceLogging')!
    await act(async () => input.blur())
    expect(input.closest('.field-type')!.querySelector('.react-select--single-value')).toBeNull()
    expect(input.value).toBe('')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    expect(
      JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body).changes
        .deviceLogging,
    ).toBe('')
    await act(async () => root.render(null))
    await render(true, { ...row, asset: { ...row.asset, deviceLogging: '' } as never })
    expect(
      container
        .querySelector('#review-deviceLogging')!
        .closest('.field-type')!
        .querySelector('.react-select--single-value'),
    ).toBeNull()
  })

  it('stops when the record changed since opening it', async () => {
    const fetch = vi.fn(async () => ({
      ok: false,
      json: async () => ({ message: 'This record changed. Reload it before saving.' }),
    }))
    vi.stubGlobal('fetch', fetch)
    await render()
    await typeSuggestion('deviceLogging', 'Local syslog')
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

  it('reloads after confirming an existing class succeeds', async () => {
    const location = stubLocation()
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, json: async () => ({ saved: true }) })),
    )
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
    expect(location.reload).toHaveBeenCalledOnce()
  })

  it('reloads after an ordinary review save succeeds', async () => {
    const location = stubLocation()
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, json: async () => ({ saved: true }) })),
    )
    await render()
    await typeSuggestion('deviceLogging', 'Central/SIEM')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    expect(location.reload).toHaveBeenCalledOnce()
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

  it('edits one of multiple virtual services without changing the other', async () => {
    const fetch = vi.fn(async () => ({ ok: false, json: async () => ({ message: 'Save failed' }) }))
    vi.stubGlobal('fetch', fetch)
    await render(true, {
      ...row,
      kind: 'virtual',
      asset: {
        ...row.asset,
        services: [
          { id: 'first', transport: 'tcp', port: 443, protocol: 'HTTPS' },
          { id: 'second', transport: 'tcp', port: 502, protocol: 'Modbus' },
        ],
      } as never,
    })
    const first = container.querySelectorAll('.lifecycle-review__service')[0]
    const change = async (element: HTMLInputElement | HTMLSelectElement, value: string) => {
      await act(async () => {
        const prototype =
          element instanceof HTMLSelectElement
            ? HTMLSelectElement.prototype
            : HTMLInputElement.prototype
        Object.getOwnPropertyDescriptor(prototype, 'value')!.set!.call(element, value)
        element.dispatchEvent(
          new Event(element instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true }),
        )
      })
    }
    await change(first.querySelector('select')!, 'udp')
    await change(first.querySelector('input[type="number"]')!, '53')
    await change(first.querySelector('input[required]')!, 'DNS')
    await change(first.querySelectorAll('input')[2], '192.0.2.10')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Save changes')!
        .click(),
    )
    const body = JSON.parse((fetch.mock.calls[0] as unknown as [string, { body: string }])[1].body)
    expect(body.changes.services).toEqual([
      { id: 'first', transport: 'udp', port: 53, protocol: 'DNS', address: '192.0.2.10' },
      { id: 'second', transport: 'tcp', port: 502, protocol: 'Modbus' },
    ])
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
    await typeSuggestion('deviceLogging', 'Local log')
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

    const renderNavigation = async () =>
      act(async () =>
        root.render(
          <>
            <NavGroup label="OT inventory">
              <Link className="nav__link" href="/admin/collections/assets">
                Assets
              </Link>
            </NavGroup>
            <LifecycleReviewNavLink />
          </>,
        ),
      )
    await renderNavigation()
    const inventoryGroup = document.getElementById('nav-group-OT inventory')!
    const inventoryContent = inventoryGroup.querySelector('.nav-group__content')!
    expect([...inventoryContent.querySelectorAll('a')].map((link) => link.textContent)).toEqual([
      'Assets',
      'Lifecycle review',
      'Reports',
    ])
    expect(inventoryContent.querySelector('a[href="/admin/lifecycle-review"]')?.textContent).toBe(
      'Lifecycle review',
    )
    expect(inventoryContent.querySelector('a[href="/admin/reports"]')?.textContent).toBe('Reports')
    expect(
      inventoryContent
        .querySelector('a[href="/admin/lifecycle-review"]')
        ?.getAttribute('aria-current'),
    ).toBe('page')
    expect(inventoryContent.querySelector('.nav__link-indicator')).not.toBeNull()
    navigation.pathname = '/admin/reports'
    await renderNavigation()
    expect(
      inventoryContent.querySelector('a[href="/admin/reports"] .nav__link-indicator'),
    ).not.toBeNull()
    expect(
      inventoryContent.querySelector('a[href="/admin/reports"]')?.getAttribute('aria-current'),
    ).toBe('page')
    navigation.pathname = '/admin/assets'
    await renderNavigation()
    expect(inventoryContent.querySelector('.nav__link-indicator')).toBeNull()
    expect(inventoryContent.querySelector('a[aria-current]')).toBeNull()
  })

  it('saves a completed human review and navigates to the next record', async () => {
    const location = stubLocation()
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
    await typeSuggestion('inventoryReviewNotes', 'Walkdown register', true)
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
    expect(location.assign).toHaveBeenCalledWith('/admin/lifecycle-review?site=site-1&step=2')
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
            inventoryReviewedAt: container.querySelector<HTMLInputElement>(
              '#review-inventoryReviewedAt',
            )!.value,
            inventoryReviewedBy: 'Test reviewer',
            inventoryReviewNotes: 'Walkdown register',
            inventoryReviewDue: container.querySelector<HTMLInputElement>(
              '#review-inventoryReviewDue',
            )!.value,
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
    await typeSuggestion('deviceLogging', 'Local syslog')
    const save = [...container.querySelectorAll('button')].find(
      (item) => item.textContent === 'Save changes',
    )!
    await act(async () => save.click())
    expect(container.textContent).toContain('Permission revoked')
    await act(async () => save.click())
    expect(container.textContent).toContain('Could not save this record')
    expect(container.querySelector<HTMLInputElement>('#review-deviceLogging')?.value).toBe(
      'Local syslog',
    )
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
    await typeSuggestion('deviceLogging', 'Local syslog')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((item) => item.textContent === 'Save changes')!
        .click(),
    )
    expect(container.textContent).toContain('Could not save this record')
    expect(container.querySelector<HTMLInputElement>('#review-deviceLogging')?.value).toBe(
      'Local syslog',
    )
  })
})
