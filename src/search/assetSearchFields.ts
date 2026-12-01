export type AssetSearchFieldKind = 'date' | 'keyword' | 'number' | 'text'

export const maxAssetSearchLength = 500

type AssetSearchField = {
  kind: AssetSearchFieldKind
  path: string
  wherePath?: string
  whereField?: string
}

// This browser-safe manifest drives both Lucene parsing and Payload filter serialization.
export const assetSearchFields: Record<string, AssetSearchField> = {
  productfamily: { kind: 'text', path: 'productFamily' },
  partnumber: { kind: 'text', path: 'partNumber' },
  ordernumber: { kind: 'text', path: 'orderNumber' },
  softwareversion: { kind: 'text', path: 'softwareVersion' },
  versioncomponent: { kind: 'text', path: 'versionComponent' },
  assetowner: { kind: 'text', path: 'assetOwner' },
  assetnumber: { kind: 'text', path: 'assetNumber', wherePath: 'assetNumber' },
  hostname: { kind: 'text', path: 'hostname', wherePath: 'hostname' },
  uuid: { kind: 'keyword', path: 'uuid' },
  lifecycle: { kind: 'keyword', path: 'lifecycle' },
  physicalkind: { kind: 'keyword', path: 'physicalKind' },
  catalog: { kind: 'text', path: 'catalogNumber' },
  catalognumber: { kind: 'text', path: 'catalogNumber' },
  assetclass: { kind: 'text', path: 'assetClass.name' },
  assetclassid: { kind: 'keyword', path: 'assetClass' },
  class: { kind: 'text', path: 'assetClass.name' },
  classid: { kind: 'keyword', path: 'assetClass', wherePath: 'assetClass' },
  createdat: { kind: 'date', path: 'createdAt' },
  deletedat: { kind: 'date', path: 'deletedAt' },
  description: { kind: 'text', path: 'description' },
  firmware: { kind: 'text', path: 'firmwareVersion' },
  firmwareversion: { kind: 'text', path: 'firmwareVersion' },
  gateway: { kind: 'text', path: 'gatewayAddress', wherePath: 'gatewayAddress' },
  gatewayaddress: { kind: 'text', path: 'gatewayAddress' },
  hardware: { kind: 'text', path: 'hardwareVersion' },
  hardwareversion: { kind: 'text', path: 'hardwareVersion' },
  importsource: { kind: 'text', path: 'importSource' },
  id: { kind: 'keyword', path: 'id' },
  ip: { kind: 'keyword', path: 'ipAddress', wherePath: 'ipAddress' },
  ipaddress: { kind: 'keyword', path: 'ipAddress' },
  lastimportedat: { kind: 'date', path: 'lastImportedAt' },
  lastseen: { kind: 'date', path: 'lastSeen' },
  location: { kind: 'text', path: 'location' },
  mac: { kind: 'keyword', path: 'macAddress', wherePath: 'macAddress' },
  macaddress: { kind: 'keyword', path: 'macAddress' },
  model: { kind: 'text', path: 'model' },
  name: { kind: 'text', path: 'name' },
  networkmask: { kind: 'text', path: 'networkMask' },
  notes: { kind: 'text', path: 'notes' },
  operatingsystem: { kind: 'text', path: 'operatingSystem' },
  os: { kind: 'text', path: 'operatingSystem', wherePath: 'operatingSystem' },
  osaccuracy: { kind: 'number', path: 'osAccuracy' },
  owner: { kind: 'text', path: 'assetOwner', wherePath: 'assetOwner' },
  protocol: { kind: 'keyword', path: 'protocols' },
  protocols: { kind: 'keyword', path: 'protocols' },
  serialnumber: { kind: 'text', path: 'serialNumber' },
  site: { kind: 'text', path: 'site.name' },
  siteid: { kind: 'keyword', path: 'site', wherePath: 'site' },
  sitetype: { kind: 'text', path: 'site.type.name' },
  purdue: { kind: 'keyword', path: 'purdueLevels' },
  purduelevels: { kind: 'keyword', path: 'purdueLevels', wherePath: 'purdueLevels' },
  sourceversion: { kind: 'text', path: 'sourceVersion' },
  status: { kind: 'keyword', path: 'status' },
  tag: { kind: 'text', path: 'tagNames', wherePath: 'tagNames' },
  tags: { kind: 'text', path: 'tagNames', wherePath: 'tagNames' },
  tagname: { kind: 'text', path: 'tagNames', wherePath: 'tagNames' },
  type: { kind: 'text', path: 'assetClass.name' },
  updatedat: { kind: 'date', path: 'updatedAt' },
  vendor: { kind: 'text', path: 'vendor' },
  vulnerabilitycount: {
    kind: 'number',
    path: 'vulnerabilityCount',
    wherePath: 'vulnerabilityCount',
    whereField: 'vulnerabilityCount',
  },
}

export const graphicalAssetFieldNames = Object.fromEntries(
  Object.entries(assetSearchFields).flatMap(([name, field]) =>
    field.wherePath ? [[field.wherePath, field.whereField || name]] : [],
  ),
)
