export const inventoryPriorityFields = [
  { value: 'protocols', label: 'Communication protocols' },
  { value: 'criticality', label: 'Criticality' },
  { value: 'assetNumber', label: 'Asset number' },
  { value: 'assetClass', label: 'Asset role / type' },
  { value: 'hostname', label: 'Hostname' },
  { value: 'ipAddress', label: 'IP address' },
  { value: 'deviceLogging', label: 'Device logging' },
  { value: 'macAddress', label: 'MAC address' },
  { value: 'vendor', label: 'Manufacturer' },
  { value: 'model', label: 'Model' },
  { value: 'operatingSystem', label: 'Operating system' },
  { value: 'location', label: 'Physical location' },
  { value: 'services', label: 'Ports / services' },
  { value: 'deviceAccounts', label: 'User accounts' },
] as const

export const inventoryCustomMappings = [
  ...inventoryPriorityFields,
  { value: 'backupDetails', label: 'Backup frequency / type' },
  { value: 'baselineImage', label: 'Baseline image' },
  { value: 'assetOwner', label: 'Department / owner' },
  { value: 'distributor', label: 'Distributor' },
  { value: 'firmwareVersion', label: 'Firmware version' },
  { value: 'softwareVersion', label: 'Software version' },
  { value: 'operatingSystemVersion', label: 'Operating system version' },
  { value: 'vlans', label: 'VLAN' },
  { value: 'endpointProtection', label: 'Antivirus / endpoint protection' },
  { value: 'manufacturedAt', label: 'Date of manufacture' },
  { value: 'hypervisor', label: 'Hypervisor' },
  { value: 'localTimeZone', label: 'Local time zone' },
  { value: 'hypervisorLocation', label: 'Location within hypervisor' },
  { value: 'networkMonitoring', label: 'Network monitoring' },
  { value: 'description', label: 'Description' },
  { value: 'notes', label: 'Notes' },
  { value: 'communicationMethod', label: 'Primary communication method' },
  { value: 'serialNumber', label: 'Serial number' },
  { value: 'timeSource', label: 'Time source' },
] as const

export type InventoryPriorityField = (typeof inventoryPriorityFields)[number]['value']
export type InventoryFieldStatus = 'recorded' | 'not-applicable' | 'missing' | 'conflict'

type InventoryInput = Partial<
  Record<
    | InventoryPriorityField
    | 'networkAddresses'
    | 'networkMACs'
    | 'fieldProvenance'
    | 'supportedProtocols',
    unknown
  >
> & {
  inventoryNotApplicable?: { field: string; reason: string }[] | null
}

const present = (value: unknown): boolean =>
  typeof value === 'string'
    ? Boolean(value.trim())
    : Array.isArray(value)
      ? value.length > 0
      : value !== null && value !== undefined

export const assessInventory = (
  asset: InventoryInput,
  criticalityCount: number,
  hasServices: boolean,
  equivalents: Partial<Record<InventoryPriorityField, string>> = {},
): Record<InventoryPriorityField, InventoryFieldStatus> => {
  const provenance = asset.fieldProvenance as
    { assetClass?: { source?: string } } | null | undefined
  const exceptions = new Set(
    (asset.inventoryNotApplicable || [])
      .filter(({ reason }) => present(reason))
      .map(({ field }) => field),
  )
  return Object.fromEntries(
    inventoryPriorityFields.map(({ value }) => {
      const recorded =
        value === 'criticality'
          ? criticalityCount === 1
          : value === 'services'
            ? hasServices
            : value === 'protocols'
              ? present(asset.protocols) || present(asset.supportedProtocols)
              : value === 'assetClass' && provenance?.assetClass?.source === 'default'
                ? false
                : value === 'ipAddress'
                  ? present(asset.ipAddress) || present(asset.networkAddresses)
                  : value === 'macAddress'
                    ? present(asset.macAddress) || present(asset.networkMACs)
                    : present(asset[value])
      const status =
        value === 'criticality' && criticalityCount > 1
          ? 'conflict'
          : recorded || present(equivalents[value])
            ? 'recorded'
            : exceptions.has(value)
              ? 'not-applicable'
              : 'missing'
      return [value, status]
    }),
  ) as Record<InventoryPriorityField, InventoryFieldStatus>
}
