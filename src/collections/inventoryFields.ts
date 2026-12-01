import type { Field } from 'payload'
import { array as validateArray } from 'payload/shared'
import { inventoryPriorityFields } from '../domain/inventoryQuality'

export const inventoryFields: Field[] = [
  { name: 'assetNumber', label: 'Organization asset number', type: 'text', index: true },
  { name: 'hostname', label: 'Hostname', type: 'text', index: true },
  {
    name: 'supportedProtocols',
    label: 'Supported communication protocols',
    type: 'textarea',
    admin: {
      description:
        'Document supported protocols and their source. Support does not mean they are enabled.',
    },
  },
  {
    name: 'deviceLogging',
    label: 'Device logging',
    type: 'textarea',
    admin: {
      description: 'How device logs are collected and their destination or register reference.',
    },
  },
  {
    name: 'deviceAccounts',
    label: 'Expected device accounts',
    type: 'textarea',
    admin: {
      description:
        'Record account roles or the account register reference. Do not enter credentials.',
    },
  },
  { name: 'backupDetails', label: 'Backup frequency / type', type: 'text' },
  { name: 'baselineImage', label: 'Known-good image reference', type: 'text' },
  { name: 'distributor', type: 'text' },
  { name: 'operatingSystemVersion', label: 'Operating system version', type: 'text' },
  {
    name: 'hypervisor',
    type: 'text',
    admin: { description: 'Hypervisor type or host reference, when applicable.' },
  },
  { name: 'hypervisorLocation', label: 'Location within hypervisor', type: 'text' },
  { name: 'endpointProtection', label: 'Antivirus / endpoint protection', type: 'text' },
  { name: 'manufacturedAt', label: 'Date of manufacture', type: 'date' },
  { name: 'localTimeZone', label: 'Local time zone', type: 'text' },
  { name: 'networkMonitoring', label: 'Network monitoring', type: 'textarea' },
  { name: 'communicationMethod', label: 'Primary communication method', type: 'text' },
  { name: 'timeSource', label: 'Time source', type: 'text' },
  { name: 'inventoryReviewedAt', label: 'Inventory reviewed on', type: 'date' },
  { name: 'inventoryReviewedBy', label: 'Inventory reviewer', type: 'text' },
  { name: 'inventoryReviewDue', label: 'Next inventory review due', type: 'date' },
  {
    name: 'inventoryReviewNotes',
    label: 'Inventory review evidence',
    type: 'textarea',
    admin: {
      description: 'Record the walkdown, drawing, work order, or other verification reference.',
    },
  },
  {
    name: 'networkAdapterVendor',
    label: 'Network adapter manufacturer',
    type: 'text',
    admin: {
      description: 'Reported adapter manufacturer, not necessarily the device manufacturer.',
    },
  },
  {
    name: 'operatingSystemVendor',
    label: 'Operating system vendor',
    type: 'text',
  },
  {
    name: 'inventoryNotApplicable',
    label: 'Inventory fields not applicable',
    type: 'array',
    maxRows: inventoryPriorityFields.length,
    admin: { description: 'Explain why a high-priority field does not apply to this asset.' },
    fields: [
      { name: 'field', type: 'select', required: true, options: [...inventoryPriorityFields] },
      { name: 'reason', type: 'text', required: true },
    ],
    validate: (value, options) => {
      if (!Array.isArray(value)) return validateArray(value, options)
      if (value.some((entry) => !entry || typeof entry !== 'object' || Array.isArray(entry)))
        return 'Each entry must contain a field and a reason.'
      const entries = value as { field?: unknown; reason?: unknown }[]
      const fields = entries.map((entry) => entry.field)
      if (fields.length !== new Set(fields).size) return 'Select each field only once.'
      if (entries.some((entry) => typeof entry.reason !== 'string' || !entry.reason.trim()))
        return 'Enter a reason for each field.'
      return validateArray(value, options)
    },
  },
]
