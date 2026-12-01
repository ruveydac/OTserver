'use client'

import { Banner, Button, SelectInput, TextInput } from '@payloadcms/ui'
import SuggestedInput from './SuggestedInput'
import type { Asset, VirtualSystem } from '@/payload-types'
import type { InventoryQualityRow } from '@/application/inventoryQuality'
import type { InventoryPriorityField } from '@/domain/inventoryQuality'
import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
  type MouseEvent,
} from 'react'

type Option = { value: string; label: string; isOther?: boolean }
type Field = { value: InventoryPriorityField; label: string }
type Editable = {
  assetNumber?: string | null
  hostname?: string | null
  supportedProtocols?: string | null
  deviceLogging?: string | null
  deviceAccounts?: string | null
  assetClass?: string | null
  ipAddress?: string | null
  macAddress?: string | null
  vendor?: string | null
  model?: string | null
  operatingSystem?: string | null
  location?: string | null
  protocols?: string[] | null
  manualTags?: string[]
  inventoryReviewedAt?: string | null
  inventoryReviewedBy?: string | null
  inventoryReviewNotes?: string | null
  inventoryReviewDue?: string | null
  inventoryNotApplicable?: { id?: string | null; field: string; reason: string }[]
  services?: VirtualSystem['services']
}

const textFields = [
  { name: 'assetNumber', label: 'Asset number / tag', group: 'Identification' },
  { name: 'vendor', label: 'Manufacturer', group: 'Identification' },
  { name: 'model', label: 'Model', group: 'Identification' },
  { name: 'hostname', label: 'Hostname', group: 'Network' },
  { name: 'ipAddress', label: 'IP address', group: 'Network' },
  { name: 'macAddress', label: 'MAC address', group: 'Network' },
  { name: 'operatingSystem', label: 'Operating system', group: 'Operations' },
  { name: 'location', label: 'Physical location', group: 'Operations' },
] as const

const date = (value: string | null | undefined) => value?.slice(0, 10) || ''
const relation = (value: unknown) =>
  value && typeof value === 'object' && 'id' in value ? String(value.id) : String(value || '')
const today = () => new Date().toLocaleDateString('en-CA')
const sixMonths = () => {
  const now = new Date()
  const day = now.getDate()
  now.setDate(1)
  now.setMonth(now.getMonth() + 6)
  now.setDate(Math.min(day, new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate()))
  return now.toLocaleDateString('en-CA')
}
const initialValues = (
  asset: Asset | VirtualSystem,
  reviewer: string,
  canEdit: boolean,
): Editable => ({
  assetNumber: asset.assetNumber || '',
  hostname: asset.hostname || '',
  supportedProtocols: asset.supportedProtocols || '',
  deviceLogging: asset.deviceLogging || '',
  deviceAccounts: asset.deviceAccounts || '',
  assetClass: relation(asset.assetClass),
  ipAddress: asset.ipAddress || '',
  macAddress: asset.macAddress || '',
  vendor: asset.vendor || '',
  model: asset.model || '',
  operatingSystem: asset.operatingSystem || '',
  location: asset.location || '',
  protocols: asset.protocols || [],
  manualTags: (asset.manualTags || []).map(relation),
  inventoryReviewedAt: canEdit ? today() : date(asset.inventoryReviewedAt),
  inventoryReviewedBy: canEdit ? reviewer : asset.inventoryReviewedBy || '',
  inventoryReviewNotes: asset.inventoryReviewNotes || '',
  inventoryReviewDue: canEdit ? sixMonths() : date(asset.inventoryReviewDue),
  inventoryNotApplicable: (asset.inventoryNotApplicable || []).map(({ id, field, reason }) => ({
    id,
    field,
    reason,
  })),
  ...('services' in asset ? { services: asset.services || [] } : {}),
})

export default function ReviewForm({
  admin,
  api,
  canEdit,
  canCreateRules,
  accountOptions,
  reviewer,
  classes,
  criticalityTags,
  current,
  fields,
  next,
  position,
  previous,
  qualityURL,
  total,
  protocolOptions,
  protocolSuggestions = [],
}: {
  admin: string
  api: string
  canEdit: boolean
  canCreateRules: boolean
  accountOptions: Option[]
  reviewer: string
  classes: Option[]
  criticalityTags: Option[]
  current: InventoryQualityRow
  fields: Field[]
  next?: string
  previous?: string
  qualityURL: string
  position: number
  total: number
  protocolOptions: Option[]
  protocolSuggestions?: Option[]
}) {
  const asset = current.asset
  const [saved] = useState(() => initialValues(asset, reviewer, canEdit))
  const [draft, setDraft] = useState(saved)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [exceptionOpen, setExceptionOpen] = useState('')
  const [suggestedProtocols, setSuggestedProtocols] = useState([
    ...protocolOptions,
    ...protocolSuggestions.filter(
      ({ value }) => !protocolOptions.some((option) => option.value === value),
    ),
  ])
  const allowUnload = useRef(false)
  const changed = (Object.keys(draft) as (keyof Editable)[]).filter(
    (key) => JSON.stringify(draft[key]) !== JSON.stringify(saved[key]),
  )
  const modified = changed.length > 0
  const recordURL = `${admin}/collections/${current.kind === 'virtual' ? 'virtual-systems' : 'assets'}/${asset.id}${current.kind === 'physical' ? '/edit' : ''}`
  const exception = (field: string) =>
    draft.inventoryNotApplicable?.find((item) => item.field === field)?.reason || ''
  const updateException = (field: string, reason: string) => {
    setDraft((value) => ({
      ...value,
      inventoryNotApplicable: [
        ...(value.inventoryNotApplicable || []).filter((item) => item.field !== field),
        ...(reason
          ? [
              {
                ...value.inventoryNotApplicable?.find((item) => item.field === field),
                field,
                reason,
              },
            ]
          : []),
      ],
    }))
  }
  const set = (key: keyof Editable, value: Editable[keyof Editable]) => {
    setDraft((old) => ({ ...old, [key]: value }))
    setMessage('')
  }
  const addProtocol = (value: string) => {
    const protocol = value.trim()
    if (
      protocol &&
      !suggestedProtocols.some(({ value }) => value.toLowerCase() === protocol.toLowerCase())
    )
      setSuggestedProtocols((old) => [...old, { value: protocol, label: protocol }])
  }
  const confirmClass = async () => {
    if (!canEdit || modified || busy) return
    setBusy(true)
    setError('')
    try {
      const response = await fetch(
        `${api}/assets/${encodeURIComponent(String(asset.id))}/confirm-class?${new URLSearchParams({ updatedAt: asset.updatedAt })}`,
        { method: 'POST', credentials: 'same-origin' },
      )
      const result = (await response.json()) as {
        errors?: { message?: string }[]
        message?: string
      }
      if (!response.ok)
        throw new Error(
          result.errors?.[0]?.message || result.message || 'Could not confirm the class.',
        )
      window.location.reload()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not confirm the class.')
      setBusy(false)
    }
  }
  const confirmNavigation = (event: MouseEvent<HTMLAnchorElement>) => {
    if (
      modified &&
      !allowUnload.current &&
      !window.confirm('Leave this record without saving your changes?')
    )
      event.preventDefault()
  }
  useEffect(() => {
    if (!modified) return
    const warn = (event: BeforeUnloadEvent) => {
      if (!allowUnload.current) event.preventDefault()
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [modified])

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!canEdit || busy) return
    const reviewAndNext =
      (event.nativeEvent as SubmitEvent).submitter?.id === 'lifecycle-save-review'
    setError('')
    setMessage('')
    if (draft.inventoryNotApplicable?.some(({ reason }) => !reason.trim())) {
      setError('Enter a reason for each field marked not applicable.')
      return
    }
    if (
      reviewAndNext &&
      (!draft.inventoryReviewedAt ||
        !draft.inventoryReviewedBy?.trim() ||
        !draft.inventoryReviewNotes?.trim() ||
        !draft.inventoryReviewDue)
    ) {
      setError(
        'Enter the review date, reviewer, evidence, and next review due date before saving the review.',
      )
      return
    }
    const changes = Object.fromEntries(
      changed.filter((key) => key !== 'manualTags').map((key) => [key, draft[key]]),
    )
    if (reviewAndNext) {
      changes.inventoryReviewedAt = draft.inventoryReviewedAt
      changes.inventoryReviewedBy = draft.inventoryReviewedBy
      changes.inventoryReviewNotes = draft.inventoryReviewNotes
      changes.inventoryReviewDue = draft.inventoryReviewDue
    }
    const criticalityChanged = changed.includes('manualTags')
    const previousClass = classes.find(({ value }) => value === saved.assetClass)
    const selectedClass = classes.find(({ value }) => value === draft.assetClass)
    const suggestRule =
      current.kind === 'physical' &&
      canCreateRules &&
      (!previousClass || previousClass.isOther) &&
      selectedClass &&
      !selectedClass.isOther &&
      saved.assetClass !== draft.assetClass &&
      draft.vendor?.trim() &&
      draft.model?.trim()
    const createRule = Boolean(
      suggestRule &&
      window.confirm(
        `Create an automatic classification rule for manufacturer "${draft.vendor}" and model "${draft.model}" to assign ${selectedClass.label}? Cancel saves the class without creating a rule.`,
      ),
    )
    if (!changed.length && !reviewAndNext) {
      setMessage('No changes to save.')
      return
    }
    setBusy(true)
    try {
      const response = await fetch(
        `${api}/${current.kind === 'virtual' ? 'virtual-systems' : 'assets'}/${encodeURIComponent(String(asset.id))}/inventory-review`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify({
            updatedAt: asset.updatedAt,
            changes,
            ...(criticalityChanged ? { criticality: selectedCriticality || null } : {}),
            ...(createRule ? { createRule: true } : {}),
          }),
        },
      )
      const result = (await response.json()) as {
        errors?: { message?: string }[]
        message?: string
      }
      if (!response.ok)
        throw new Error(
          result.errors?.[0]?.message || result.message || 'Could not save this record.',
        )
      allowUnload.current = true
      if (reviewAndNext && next) window.location.assign(next)
      else window.location.reload()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not save this record.')
      setBusy(false)
    }
  }

  const selectedCriticality =
    (draft.manualTags || []).filter((id) => criticalityTags.some((tag) => tag.value === id))[0] ||
    ''
  const unresolved = fields.filter(({ value }) =>
    ['missing', 'conflict'].includes(current.statuses[value]),
  )
  const checklist = fields.filter(
    ({ value }) => current.statuses[value] !== 'recorded' || exception(value),
  )

  return (
    <div className="lifecycle-review__record">
      <div className="lifecycle-review__record-heading">
        <div>
          <p className="lifecycle-review__step">
            Record {position} of {total}
          </p>
          <h2>{asset.name}</h2>
          <p>
            {current.kind === 'virtual' ? 'Virtual system' : 'Physical asset'} ·{' '}
            {asset.lifecycle || 'Lifecycle not recorded'}
          </p>
          {modified ? (
            <p role="status">Unsaved changes. Field statuses update after saving.</p>
          ) : null}
        </div>
        <a href={recordURL} onClick={confirmNavigation}>
          Open full record
        </a>
      </div>
      {unresolved.length ? (
        <div className="lifecycle-review__summary" role="status">
          <strong>
            {unresolved.length} {unresolved.length === 1 ? 'field needs' : 'fields need'} attention
          </strong>
          <p>
            {unresolved.map(({ label }) => label).join(', ')}. Check the values below or explain why
            a field does not apply.
          </p>
        </div>
      ) : (
        <div className="lifecycle-review__summary" role="status">
          <strong>All high-priority fields are documented.</strong>
          <p>Check the values against your evidence before recording a review.</p>
        </div>
      )}
      {current.conflictingMappings.length ? (
        <Banner type="error">
          Mapped custom values disagree for {current.conflictingMappings.join(', ')}.{' '}
          <a href={recordURL} onClick={confirmNavigation}>
            Resolve them in the full record
          </a>
          .
        </Banner>
      ) : null}
      {!canEdit ? (
        <Banner type="info">You can view this review, but cannot edit records in this site.</Banner>
      ) : null}
      <form onSubmit={save}>
        {(['Identification', 'Network', 'Operations'] as const).map((group) => (
          <section className="lifecycle-review__section" key={group} aria-label={group}>
            <h3>{group}</h3>
            <div className="lifecycle-review__grid">
              {group === 'Identification' ? (
                <div className="lifecycle-review__control">
                  <SelectInput
                    label="Asset role / type"
                    name="assetClass"
                    path="assetClass"
                    options={classes}
                    value={draft.assetClass || undefined}
                    onChange={(option) =>
                      set('assetClass', Array.isArray(option) ? '' : String(option?.value || ''))
                    }
                    readOnly={!canEdit}
                    placeholder="Select an asset class"
                  />
                  {current.statuses.assetClass === 'missing' ? (
                    <small>
                      The suggested class is not yet a human assignment.{' '}
                      {canEdit && draft.assetClass && draft.assetClass === saved.assetClass ? (
                        <button
                          className="lifecycle-review__text-button"
                          disabled={busy || modified}
                          type="button"
                          onClick={confirmClass}
                        >
                          Confirm this asset class
                        </button>
                      ) : null}
                      {modified
                        ? ' Save your other changes before confirming a suggested class.'
                        : null}
                    </small>
                  ) : null}
                </div>
              ) : null}
              {textFields
                .filter((item) => item.group === group)
                .map(({ name, label }) => (
                  <div className="lifecycle-review__control" key={name}>
                    {name === 'operatingSystem' ? (
                      <SuggestedInput
                        label={label}
                        name={name}
                        value={draft[name] || ''}
                        options={
                          'firmwareVersion' in asset && asset.firmwareVersion
                            ? [{ value: 'Proprietary firmware', label: 'Proprietary firmware' }]
                            : []
                        }
                        onChange={(value) => set(name, value)}
                        readOnly={!canEdit}
                      />
                    ) : (
                      <TextInput
                        label={label}
                        path={name}
                        value={draft[name] || ''}
                        onChange={(event: ChangeEvent<HTMLInputElement>) =>
                          set(name, event.target.value)
                        }
                        readOnly={!canEdit}
                      />
                    )}
                    {current.equivalents[name] ? (
                      <small>
                        Mapped custom value: {current.equivalents[name]}.{' '}
                        <a href={recordURL} onClick={confirmNavigation}>
                          Edit custom fields
                        </a>
                      </small>
                    ) : null}
                  </div>
                ))}
              {group === 'Network' ? (
                <>
                  {current.kind === 'physical' && current.endpoints.length ? (
                    <div className="lifecycle-review__related">
                      <h4>Current network endpoints</h4>
                      <ul>
                        {current.endpoints.map((endpoint) => (
                          <li key={endpoint.id}>
                            <a
                              href={`${admin}/collections/network-endpoints/${endpoint.id}`}
                              onClick={confirmNavigation}
                            >
                              {endpoint.macAddress || 'No MAC'} ·{' '}
                              {endpoint.addresses?.map(({ address }) => address).join(', ') ||
                                'No address'}
                            </a>
                          </li>
                        ))}
                      </ul>
                      <p>
                        Edit additional interface addresses in their endpoint records. The fields
                        above describe the primary address.
                      </p>
                    </div>
                  ) : null}
                  <SelectInput
                    label="Communication protocols"
                    hasMany
                    name="protocols"
                    path="protocols"
                    options={protocolOptions}
                    value={draft.protocols || []}
                    onChange={(options) =>
                      set(
                        'protocols',
                        Array.isArray(options) ? options.map(({ value }) => String(value)) : [],
                      )
                    }
                    readOnly={!canEdit}
                  />
                  <SuggestedInput
                    label="Supported communication protocols"
                    name="supportedProtocols"
                    multiple
                    options={suggestedProtocols}
                    value={draft.supportedProtocols || ''}
                    onChange={(value) => {
                      value.split('\n').forEach(addProtocol)
                      set('supportedProtocols', value)
                    }}
                    readOnly={!canEdit}
                    description="Document support separately from protocols actually observed."
                  />
                  {current.kind === 'physical' ? (
                    <div className="lifecycle-review__related">
                      <h4>Ports / services</h4>
                      {current.services.length ? (
                        <ul>
                          {current.services.map((service) => (
                            <li key={service.id}>
                              <a
                                href={`${admin}/collections/service-bindings/${service.id}`}
                                onClick={confirmNavigation}
                              >
                                {service.transport} {service.port ?? ''} {service.protocol}{' '}
                                {service.address || ''}
                              </a>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p>No current service bindings.</p>
                      )}
                      <p>
                        Service bindings belong to network endpoints. Open a binding to edit it.
                      </p>
                    </div>
                  ) : (
                    <div className="lifecycle-review__related">
                      <h4>Ports / services</h4>
                      {(draft.services || []).map((service, index) => (
                        <div className="lifecycle-review__service" key={service.id || index}>
                          <label>
                            Transport
                            <select
                              disabled={!canEdit}
                              value={service.transport}
                              onChange={(event) =>
                                set(
                                  'services',
                                  (draft.services || []).map((item, i) =>
                                    i === index
                                      ? {
                                          ...item,
                                          transport: event.target.value as
                                            'tcp' | 'udp' | 'ethernet',
                                        }
                                      : item,
                                  ),
                                )
                              }
                            >
                              <option value="tcp">TCP</option>
                              <option value="udp">UDP</option>
                              <option value="ethernet">Ethernet</option>
                            </select>
                          </label>
                          <label>
                            Port
                            <input
                              disabled={!canEdit}
                              type="number"
                              min="0"
                              max="65535"
                              step="1"
                              value={service.port ?? ''}
                              onChange={(event) =>
                                set(
                                  'services',
                                  (draft.services || []).map((item, i) =>
                                    i === index
                                      ? {
                                          ...item,
                                          port: event.target.value
                                            ? Number(event.target.value)
                                            : null,
                                        }
                                      : item,
                                  ),
                                )
                              }
                            />
                          </label>
                          <label>
                            Protocol
                            <input
                              disabled={!canEdit}
                              required
                              value={service.protocol}
                              onChange={(event) =>
                                set(
                                  'services',
                                  (draft.services || []).map((item, i) =>
                                    i === index ? { ...item, protocol: event.target.value } : item,
                                  ),
                                )
                              }
                            />
                          </label>
                          <label>
                            Address
                            <input
                              disabled={!canEdit}
                              value={service.address || ''}
                              onChange={(event) =>
                                set(
                                  'services',
                                  (draft.services || []).map((item, i) =>
                                    i === index ? { ...item, address: event.target.value } : item,
                                  ),
                                )
                              }
                            />
                          </label>
                          {canEdit ? (
                            <button
                              type="button"
                              className="lifecycle-review__text-button"
                              onClick={() =>
                                set(
                                  'services',
                                  (draft.services || []).filter((_, i) => i !== index),
                                )
                              }
                            >
                              Remove service
                            </button>
                          ) : null}
                        </div>
                      ))}
                      {!draft.services?.length ? <p>No services documented.</p> : null}
                      {canEdit ? (
                        <button
                          type="button"
                          className="lifecycle-review__text-button"
                          onClick={() =>
                            set('services', [
                              ...(draft.services || []),
                              { transport: 'tcp', protocol: '' },
                            ])
                          }
                        >
                          Add service
                        </button>
                      ) : null}
                    </div>
                  )}
                </>
              ) : null}
              {group === 'Operations' ? (
                <>
                  <SelectInput
                    label="Criticality"
                    name="criticality"
                    path="criticality"
                    isClearable
                    options={criticalityTags}
                    value={selectedCriticality || undefined}
                    onChange={(option) => {
                      const id = Array.isArray(option) ? '' : String(option?.value || '')
                      set('manualTags', [
                        ...(draft.manualTags || []).filter(
                          (tag) => !criticalityTags.some(({ value }) => value === tag),
                        ),
                        ...(id ? [id] : []),
                      ])
                    }}
                    readOnly={!canEdit || !criticalityTags.length}
                    placeholder={
                      criticalityTags.length
                        ? 'Select criticality'
                        : 'No criticality tags configured'
                    }
                  />
                  {current.statuses.criticality === 'conflict' ? (
                    <p role="alert">
                      Multiple criticality tags are assigned. Select one to resolve the conflict.
                    </p>
                  ) : null}
                  <SuggestedInput
                    label="Device logging"
                    name="deviceLogging"
                    options={['Local', 'Central/SIEM', 'Disabled'].map((value) => ({
                      value,
                      label: value,
                    }))}
                    value={draft.deviceLogging || ''}
                    onChange={(value) => set('deviceLogging', value)}
                    readOnly={!canEdit}
                  />
                  <SuggestedInput
                    label="Device accounts"
                    name="deviceAccounts"
                    multiple
                    options={accountOptions}
                    value={draft.deviceAccounts || ''}
                    onChange={(value) => set('deviceAccounts', value)}
                    readOnly={!canEdit}
                    description="Record account roles or a register reference. Do not enter credentials."
                  />
                </>
              ) : null}
            </div>
          </section>
        ))}
        <section className="lifecycle-review__section">
          <h3>Inventory checklist</h3>
          <p>
            Only gaps, conflicts, and not-applicable reasons appear here. Recorded values still need
            human verification.
          </p>
          {checklist.length ? (
            <ul className="lifecycle-review__checklist">
              {checklist.map(({ value, label }) => {
                const status = current.statuses[value]
                const reason = exception(value)
                return (
                  <li key={value}>
                    <div>
                      <strong>{label}</strong>
                      <span>
                        {status === 'not-applicable'
                          ? 'Not applicable'
                          : status === 'conflict'
                            ? 'Conflicting values'
                            : status === 'missing'
                              ? 'Missing'
                              : 'Recorded'}
                      </span>
                    </div>
                    {status === 'conflict' && current.conflictingMappings.includes(label) ? (
                      <p>
                        Mapped custom fields disagree.{' '}
                        <a href={recordURL} onClick={confirmNavigation}>
                          Resolve in the full record
                        </a>
                        .
                      </p>
                    ) : null}
                    {canEdit && (status !== 'recorded' || reason) ? (
                      <>
                        <button
                          type="button"
                          className="lifecycle-review__text-button"
                          onClick={() => setExceptionOpen(exceptionOpen === value ? '' : value)}
                        >
                          {reason ? 'Edit not-applicable reason' : 'Mark not applicable'}
                        </button>
                        {exceptionOpen === value ? (
                          <TextInput
                            label={`${label}: reason not applicable`}
                            path={`exception-${value}`}
                            value={reason}
                            onChange={(event: ChangeEvent<HTMLInputElement>) =>
                              updateException(value, event.target.value)
                            }
                          />
                        ) : null}
                      </>
                    ) : null}
                  </li>
                )
              })}
            </ul>
          ) : (
            <p>Nothing to resolve. Check the recorded values above before saving a review.</p>
          )}
        </section>
        <section className="lifecycle-review__section">
          <h3>Review details</h3>
          <p>Only record a review after checking this asset against site records or a walkdown.</p>
          <div className="lifecycle-review__grid">
            {(
              [
                ['inventoryReviewedAt', 'Reviewed on'],
                ['inventoryReviewedBy', 'Reviewer'],
                ['inventoryReviewDue', 'Next review due'],
              ] as const
            ).map(([name, label]) => (
              <div className="lifecycle-review__control" key={name}>
                <label htmlFor={`review-${name}`}>{label}</label>
                <input
                  id={`review-${name}`}
                  type={name === 'inventoryReviewedBy' ? 'text' : 'date'}
                  value={draft[name] || ''}
                  onChange={(event) => set(name, event.target.value)}
                  disabled={!canEdit}
                />
              </div>
            ))}
            <SuggestedInput
              label="Inventory review evidence"
              name="inventoryReviewNotes"
              multiple
              options={['Walkdown', 'Drawing', 'Work order', 'Expert knowledge'].map((value) => ({
                value,
                label: value,
              }))}
              value={draft.inventoryReviewNotes || ''}
              onChange={(value) => set('inventoryReviewNotes', value)}
              readOnly={!canEdit}
              description="Add the drawing, walkdown, work order, or other verification reference."
            />
          </div>
        </section>
        {error ? (
          <div role="alert">
            <Banner type="error">{error}</Banner>
          </div>
        ) : null}
        {message ? <p role="status">{message}</p> : null}
        <div className="lifecycle-review__actions">
          <nav aria-label="Review assets">
            {previous ? (
              <a href={previous} onClick={confirmNavigation}>
                Previous asset
              </a>
            ) : null}
            {next ? (
              <a href={next} onClick={confirmNavigation}>
                Skip to next asset
              </a>
            ) : null}
          </nav>
          {canEdit ? (
            <div className="lifecycle-review__save">
              <Button
                buttonStyle="secondary"
                disabled={busy || !modified}
                margin={false}
                type="submit"
              >
                Save changes
              </Button>
              <Button id="lifecycle-save-review" disabled={busy} margin={false} type="submit">
                {busy ? 'Saving…' : next ? 'Save review and next' : 'Save review'}
              </Button>
            </div>
          ) : null}
        </div>
      </form>
      {!next ? (
        <p className="lifecycle-review__end">
          End of site list. <a href={qualityURL}>Check remaining inventory gaps</a>.
        </p>
      ) : null}
    </div>
  )
}
