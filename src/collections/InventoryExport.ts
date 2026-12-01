import { ReadableStream, TextEncoderStream } from 'node:stream/web'
import { APIError, parseParams, type PayloadHandler } from 'payload'
import { inventoryQualityRows } from '../application/inventoryQuality'
import { inventoryPriorityFields } from '../domain/inventoryQuality'

const columns = [
  'Asset ID',
  'Asset name',
  'Site',
  'Active / supported communication protocols',
  'Asset criticality',
  'Asset number',
  'Asset role / type',
  'Hostname',
  'IP address',
  'Logging',
  'MAC address',
  'Manufacturer',
  'Model',
  'Operating system',
  'Physical location / address',
  'Ports / services',
  'User accounts',
  'Backup frequency / type',
  'Baseline image',
  'Department / owner',
  'Distributor',
  'Firmware / software version',
  'OS version',
  'Physical or virtual',
  'VLAN',
  'Antivirus / endpoint protection',
  'Date of manufacture',
  'Hypervisor',
  'Local time zone',
  'Location within hypervisor',
  'Network monitoring',
  'Notes / description',
  'Primary communication method',
  'Serial number',
  'Time source',
  'Not applicable with reason',
  'Missing or conflicting high-priority fields',
  'Conflicting mapped custom fields',
  'Inventory reviewed on',
  'Inventory reviewer',
  'Next inventory review due',
  'Inventory review evidence',
] as const

const csv = (value: unknown) => {
  const raw = value == null ? '' : String(value)
  const safe = /^[\s]*[=+\-@]/.test(raw) ? `'${raw}` : raw
  return /[",\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe
}

export const exportInventoryCSV: PayloadHandler = async (req) => {
  if (req.query.includeVirtual === 'true' && typeof req.query.search === 'string')
    throw new APIError('Asset search cannot be combined with virtual-system export.', 400)
  const { where } = parseParams(req.query)
  const rows = inventoryQualityRows({
    payload: req.payload,
    req,
    where,
    includeDetails: true,
    includeVirtual: req.query.includeVirtual === 'true',
  })
  const first = await rows.next()
  const stream = ReadableStream.from(
    (async function* () {
      yield `\uFEFF${columns.map(csv).join(',')}\r\n`
      for (let next = first; !next.done; next = await rows.next()) {
        const row = next.value
        const { asset, criticality, endpoints, observedVlans, services, statuses } = row
        const addresses = [
          ...new Set([
            ...(asset.ipAddress ? [asset.ipAddress] : []),
            ...('networkAddresses' in asset
              ? (asset.networkAddresses || []).map(({ address }) => address)
              : []),
          ]),
        ]
        const macs = [
          ...new Set([
            ...(asset.macAddress ? [asset.macAddress] : []),
            ...('networkMACs' in asset
              ? (asset.networkMACs || []).map(({ address }) => address)
              : []),
          ]),
        ]
        const value = (field: string, recorded: unknown) =>
          typeof recorded === 'string' && recorded.trim() ? recorded : row.equivalents[field]
        const provenance = 'fieldProvenance' in asset ? asset.fieldProvenance : undefined
        const defaultClass =
          provenance && typeof provenance === 'object' && !Array.isArray(provenance)
            ? (provenance as { assetClass?: { source?: string } }).assetClass?.source === 'default'
            : false
        const values = [
          asset.id,
          asset.name,
          row.siteName || (typeof asset.site === 'object' ? asset.site.id : asset.site),
          value(
            'protocols',
            [
              asset.protocols?.length ? `Recorded: ${asset.protocols.join('; ')}` : '',
              asset.supportedProtocols ? `Supported: ${asset.supportedProtocols}` : '',
            ]
              .filter(Boolean)
              .join('; '),
          ),
          value('criticality', criticality.join('; ')),
          value('assetNumber', asset.assetNumber),
          value(
            'assetClass',
            defaultClass && row.equivalents.assetClass
              ? undefined
              : row.assetClassName ||
                  (typeof asset.assetClass === 'object' ? asset.assetClass?.id : asset.assetClass),
          ),
          value('hostname', asset.hostname),
          value('ipAddress', addresses.join('; ')),
          value('deviceLogging', asset.deviceLogging),
          value('macAddress', macs.join('; ')),
          value('vendor', asset.vendor),
          value('model', asset.model),
          value('operatingSystem', asset.operatingSystem),
          value('location', asset.location),
          value(
            'services',
            services
              .map(({ address, transport, port, protocol }) =>
                [address, `${transport}${port == null ? '' : `/${port}`}`, protocol]
                  .filter(Boolean)
                  .join(' '),
              )
              .join('; '),
          ),
          value('deviceAccounts', asset.deviceAccounts),
          value('backupDetails', asset.backupDetails),
          value('baselineImage', asset.baselineImage),
          value('assetOwner', asset.assetOwner),
          value('distributor', asset.distributor),
          [
            value('firmwareVersion', asset.firmwareVersion),
            value('softwareVersion', asset.softwareVersion),
          ]
            .filter(Boolean)
            .join('; '),
          value('operatingSystemVersion', asset.operatingSystemVersion),
          row.kind === 'virtual' ? 'Virtual' : 'Physical',
          value(
            'vlans',
            [
              ...endpoints.flatMap((endpoint) =>
                (endpoint.vlans || []).map(
                  ({ idNumber }) =>
                    `${endpoint.name || endpoint.interfaceKey || endpoint.macAddress || 'Interface'}: ${idNumber}`,
                ),
              ),
              ...('vlans' in asset
                ? (asset.vlans || []).map((vlan) => `${vlan.interface}: ${vlan.idNumber}`)
                : []),
              ...observedVlans,
            ].join('; '),
          ),
          value('endpointProtection', asset.endpointProtection),
          value('manufacturedAt', asset.manufacturedAt),
          value('hypervisor', 'hypervisor' in asset ? asset.hypervisor : ''),
          value('localTimeZone', asset.localTimeZone),
          value(
            'hypervisorLocation',
            'hypervisorLocation' in asset ? asset.hypervisorLocation : '',
          ),
          value('networkMonitoring', asset.networkMonitoring),
          [value('description', asset.description), value('notes', asset.notes)]
            .filter(Boolean)
            .join('; '),
          value('communicationMethod', asset.communicationMethod),
          value('serialNumber', asset.serialNumber),
          value('timeSource', asset.timeSource),
          (asset.inventoryNotApplicable || [])
            .map(
              ({ field, reason }) =>
                `${inventoryPriorityFields.find(({ value }) => value === field)?.label || field}: ${reason}`,
            )
            .join('; '),
          inventoryPriorityFields
            .filter(({ value }) => statuses[value] === 'missing' || statuses[value] === 'conflict')
            .map(
              ({ value, label }) =>
                `${label}${statuses[value] === 'conflict' ? ' (conflicting)' : ''}`,
            )
            .join('; '),
          row.conflictingMappings.join('; '),
          asset.inventoryReviewedAt,
          asset.inventoryReviewedBy,
          asset.inventoryReviewDue,
          asset.inventoryReviewNotes,
        ]
        yield `${values.map(csv).join(',')}\r\n`
      }
    })(),
  ).pipeThrough(new TextEncoderStream())
  return new Response(stream as unknown as BodyInit, {
    headers: {
      'Cache-Control': 'no-store',
      'Content-Disposition': 'attachment; filename="inventory-cisa.csv"',
      'Content-Type': 'text/csv; charset=utf-8',
    },
  })
}
