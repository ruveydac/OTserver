export type AffectedProduct = {
  cpe?: string
  conditional?: boolean
  orderNumber?: string
  simple?: boolean
  source?: 'CSAF'
  versionScheme?: 'intdot' | 'semver'
  part: string
  product: string
  vendor: string
  version: string
  versionEndExcluding?: string
  versionEndIncluding?: string
  versionStartExcluding?: string
  versionStartIncluding?: string
}

export type VulnerabilityCandidate = {
  affected?: AffectedProduct[] | null
  csafAffected?: AffectedProduct[] | null
  csafNotAffected?: AffectedProduct[] | null
  csafNotAffectedIncomplete?: boolean | null
  cve: string
  cvssScore?: null | number
  cvssSeverity?: null | string
  knownExploited?: boolean | null
  status?: null | string
}

export type VulnerabilityMatch = {
  cpe?: string
  components?: { id: string; name: string; version: string }[]
  constraint: string
  cve: string
  cvssScore?: null | number
  cvssSeverity?: null | string
  knownExploited: boolean
  matchedProduct: string
  matchedVendor: string
  version: string
  versionEvidence: string
  confidence?: 'supported' | 'potential'
  reason?: string
}

export type AssetMatchInput = {
  catalogNumber?: null | string
  firmwareVersion?: null | string
  hardwareVersion?: null | string
  metadataMatch?: unknown
  model?: null | string
  operatingSystem?: null | string
  operatingSystemVendor?: null | string
  orderNumber?: null | string
  osAccuracy?: null | number
  partNumber?: null | string
  productFamily?: null | string
  softwareVersion?: null | string
  vendor?: null | string
}

export const MATCH_FIELDS = [
  'vendor',
  'model',
  'catalogNumber',
  'operatingSystem',
  'firmwareVersion',
  'hardwareVersion',
  'softwareVersion',
  'operatingSystemVendor',
  'orderNumber',
  'partNumber',
  'productFamily',
] as const

// Legal suffixes and generic words carry no product identity; dropping them keeps
// "Siemens AG" comparable with the CPE vendor "siemens".
const NOISE_TOKENS = new Set([
  'ab',
  'ag',
  'and',
  'bv',
  'co',
  'corp',
  'corporation',
  'firmware',
  'for',
  'gmbh',
  'hardware',
  'inc',
  'kg',
  'llc',
  'ltd',
  'nv',
  'of',
  'oy',
  'plc',
  'sa',
  'series',
  'software',
  'the',
  'version',
  'versions',
])

const VENDOR_SIMILARITY = 0.8
const PRODUCT_SIMILARITY = 0.6
// ponytail: candidate window per asset; stream or narrow by vendor if a single
// product token ever pulls more than this many CVEs.
export const MAX_CANDIDATES = 5000

export const array = (value: unknown): unknown[] => (Array.isArray(value) ? value : [])

export const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

export const text = (value: unknown): string => (typeof value === 'string' ? value.trim() : '')

export const normalizeKey = (value: string): string =>
  value.toLowerCase().replaceAll(/[^a-z0-9]+/g, '')

export const searchTokens = (value: string): string[] => [
  ...new Set(
    value
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((token) => token.length > 1 && !NOISE_TOKENS.has(token)),
  ),
]

export const distinctive = (tokens: string[]): string[] =>
  tokens.filter((token) => token.length >= 4 || /[0-9]/.test(token))

const bigrams = (value: string): Set<string> => {
  const result = new Set<string>()
  for (let index = 0; index < value.length - 1; index += 1)
    result.add(value.slice(index, index + 2))
  return result
}

/** Dice coefficient over bigrams: 1 for identical strings, 0 when nothing is shared. */
export const similarity = (left: string, right: string): number => {
  if (!left || !right) return 0
  if (left === right) return 1
  const [a, b] = [bigrams(left), bigrams(right)]
  if (!a.size || !b.size) return 0
  let shared = 0
  for (const gram of a) if (b.has(gram)) shared += 1
  return (2 * shared) / (a.size + b.size)
}

/** Share of `needles` that also appear in `haystack`. */
const tokenScore = (needles: string[], haystack: string[]): number => {
  const unique = [...new Set(needles)]
  if (!unique.length) return 0
  const available = new Set(haystack)
  return unique.filter((token) => available.has(token)).length / unique.length
}

const versionSegments = (value: string): string[] =>
  value
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
    // Devices report "V2.5" where catalogs say "2.5".
    .map((segment) => segment.replace(/^v(?=[0-9])/, ''))

/**
 * Segment-wise version comparison. Numeric segments compare numerically so
 * "1.2.10" sorts after "1.2.9"; anything else compares lexicographically.
 */
export const compareVersions = (left: string, right: string): number => {
  const [a, b] = [versionSegments(left), versionSegments(right)]
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const [segmentA, segmentB] = [a[index] ?? '0', b[index] ?? '0']
    const [numberA, numberB] = [Number(segmentA), Number(segmentB)]
    const numeric = Number.isFinite(numberA) && Number.isFinite(numberB)
    if (numeric) {
      if (numberA !== numberB) return numberA < numberB ? -1 : 1
      continue
    }
    if (segmentA !== segmentB) return segmentA < segmentB ? -1 : 1
  }
  return 0
}

export const describeConstraint = (entry: AffectedProduct): string => {
  const bounds: string[] = []
  if (entry.versionStartIncluding) bounds.push(`>= ${entry.versionStartIncluding}`)
  if (entry.versionStartExcluding) bounds.push(`> ${entry.versionStartExcluding}`)
  if (entry.versionEndIncluding) bounds.push(`<= ${entry.versionEndIncluding}`)
  if (entry.versionEndExcluding) bounds.push(`< ${entry.versionEndExcluding}`)
  if (bounds.length) return bounds.join(', ')
  if (entry.version === '*') return 'all versions'
  return entry.version
}

/** A dash carries no version; a wildcard explicitly applies to every reported version. */
export const satisfiesConstraint = (version: string, entry: AffectedProduct): boolean => {
  const exact = entry.version
  if (exact && exact !== '*' && exact !== '-' && compareVersions(version, exact) !== 0) return false
  if (
    !entry.versionStartIncluding &&
    !entry.versionStartExcluding &&
    !entry.versionEndIncluding &&
    !entry.versionEndExcluding
  )
    return exact === '*' || (Boolean(exact) && exact !== '-')
  if (entry.versionStartIncluding && compareVersions(version, entry.versionStartIncluding) < 0)
    return false
  if (entry.versionStartExcluding && compareVersions(version, entry.versionStartExcluding) <= 0)
    return false
  if (entry.versionEndIncluding && compareVersions(version, entry.versionEndIncluding) > 0)
    return false
  if (entry.versionEndExcluding && compareVersions(version, entry.versionEndExcluding) >= 0)
    return false
  return true
}

const numericTokens = (value?: null | string): string[] =>
  searchTokens(text(value)).filter((token) => /[0-9]/.test(token))

/** Multi-segment versions embedded in free text, e.g. "S7-1500 V2.9" -> ["V2.9"]. */
const embeddedVersions = (value?: null | string): string[] =>
  text(value).match(/\bv?[0-9]+(?:[._][0-9]+)+\b/gi) ?? []

/**
 * Versions the asset actually reports for a CPE part. Firmware CPEs also accept a
 * version embedded in the model string, which is how many OT devices report it.
 */
export const versionEvidence = (
  asset: AssetMatchInput,
  part: string,
): { source: string; version: string }[] => {
  if (part === 'o') {
    const operatingSystem = text(asset.operatingSystem)
    const versions = embeddedVersions(operatingSystem)
    const candidates = versions.length ? versions : numericTokens(operatingSystem).slice(-1)
    return candidates.map((version) => ({ source: 'operating system', version }))
  }
  if (part === 'h') {
    const hardwareVersion = text(asset.hardwareVersion)
    return hardwareVersion ? [{ source: 'hardware version', version: hardwareVersion }] : []
  }
  return [
    ...(text(asset.firmwareVersion)
      ? [{ source: 'firmware version', version: text(asset.firmwareVersion) }]
      : []),
    ...embeddedVersions(asset.model).map((version) => ({ source: 'model', version })),
  ]
}

export const assetFingerprint = (asset: AssetMatchInput): string =>
  JSON.stringify([
    ...MATCH_FIELDS.map((field) => text(asset[field])),
    asset.osAccuracy,
    asset.metadataMatch,
  ])

/** CPE products carry the target as a suffix ("simatic_s7-1500_firmware"); it is not part of the name. */
export const productSearchKey = (product: string): string =>
  normalizeKey(product.replaceAll('_', ' ').replace(/ (?:firmware|hardware)$/, ''))

export const versionIsComparable = (value: string): boolean => /^v?\d+(?:[._]\d+)*$/i.test(value)

const intdotVersionIsComparable = (value: string): boolean => /^v?\d+(?:\.\d+)*$/i.test(value)

export const siemensOrderNumberFromProduct = (
  vendor: string,
  product: string,
): string | undefined => {
  if (!['siemens', 'siemensag'].includes(normalizeKey(vendor))) return undefined
  const match = product
    .replaceAll('_', ' ')
    .match(/(?:^|[^a-z0-9])(\d[a-z0-9]{3})\s*([a-z0-9]{2,}(?:-[a-z0-9]+)+)(?=$|[^a-z0-9])/i)
  return match ? `${match[1]} ${match[2]}`.toUpperCase() : undefined
}

const modelIdentityTokens = (value: string): string[] =>
  value.toLowerCase().match(/[a-z]+\d+[a-z0-9]*(?:-[a-z0-9]+)*/g) ?? []

/** Identity tokens match when equal or when one only adds a dash-delimited variant segment ("xc216" vs "xc216-2"). */
const modelIdentityMatches = (left: string, right: string): boolean =>
  left === right || left.startsWith(`${right}-`) || right.startsWith(`${left}-`)

const modelFamilyTokens = (value: string): string[] => [
  ...new Set(
    [...value.matchAll(/(?:^|[^a-z0-9])([a-z]{1,6})[\s_-]*(\d+)/gi)].map(
      ([, prefix, digits]) => `${prefix.toLowerCase()}${digits[0]}`,
    ),
  ),
]

const productIdentity = (model: string, product: string): boolean => {
  const name = product.replaceAll('_', ' ').replace(/ (?:firmware|software|hardware)$/i, '')
  const tokens = searchTokens(name)
  const reported = searchTokens(model)
  if (!tokens.length || !reported.length || (tokens.length === 1 && reported.length !== 1))
    return false
  const position = reported.findIndex((token) => token === tokens[0])
  return position >= 0 && tokens.every((token, index) => token === reported[position + index])
}

const productOrderNumber = (entry: AffectedProduct): string | undefined =>
  entry.orderNumber || siemensOrderNumberFromProduct(entry.vendor, entry.product)

const orderIdentity = (asset: AssetMatchInput, entry: AffectedProduct): boolean => {
  const orderNumber = productOrderNumber(entry)
  return Boolean(
    orderNumber &&
    [asset.orderNumber, asset.partNumber, asset.catalogNumber].some(
      (value) => normalizeKey(text(value)) === normalizeKey(orderNumber),
    ),
  )
}

const metadataIsResolved = (asset: AssetMatchInput): boolean => {
  const match = record(asset.metadataMatch)
  if (
    !match.catalogRevision ||
    match.catalogRevision === 'unloaded' ||
    match.status === 'unmatched'
  )
    return true
  return (
    match.status === 'matched' &&
    array(match.manufacturerIDs).length === 1 &&
    array(match.products).length === 1
  )
}

export const matchAssetVulnerabilities = (
  asset: AssetMatchInput,
  candidates: VulnerabilityCandidate[],
): VulnerabilityMatch[] => {
  const vendor = text(asset.vendor)
  const model = text(asset.model)
  const operatingSystem = text(asset.operatingSystem)
  if ((!vendor && !text(asset.operatingSystemVendor)) || (!model && !operatingSystem)) return []

  const vendorTokens = searchTokens(vendor)
  const productText = [model, operatingSystem, text(asset.catalogNumber), text(asset.orderNumber)]
    .filter(Boolean)
    .join(' ')
  const assetProductKeys = [
    normalizeKey(model),
    normalizeKey(operatingSystem),
    normalizeKey(text(asset.catalogNumber)),
    normalizeKey(text(asset.orderNumber)),
  ].filter((key) => key.length > 1)
  const productTokens = searchTokens(productText)
  const distinctiveTokens = distinctive(productTokens)
  if (!distinctiveTokens.length) return []

  const matches: VulnerabilityMatch[] = []
  for (const candidate of candidates) {
    let match: VulnerabilityMatch | undefined
    let bestProductScore = -1
    const affected = [
      ...(array(
        candidate.status === 'CSAF'
          ? (candidate.csafAffected ?? candidate.affected)
          : candidate.affected,
      ) as AffectedProduct[]),
      ...(candidate.status === 'CSAF'
        ? []
        : (array(candidate.csafAffected) as AffectedProduct[]).map((entry) => ({
            ...entry,
            source: 'CSAF' as const,
          }))),
    ].map((entry) =>
      (candidate.status === 'CSAF' || entry.source === 'CSAF') &&
      /^vers:all\/\*?$/.test(entry.version)
        ? { ...entry, version: '*' }
        : entry,
    )
    const identified = affected.filter(
      (entry) => productIdentity(model, entry.product) || orderIdentity(asset, entry),
    )
    for (const entry of affected) {
      if (
        identified.some(({ vendor }) => normalizeKey(vendor) === normalizeKey(entry.vendor)) &&
        !identified.includes(entry)
      )
        continue
      const entryVendorKey = normalizeKey(entry.vendor || '')
      const entryProductKey = productSearchKey(entry.product || '')
      const entryProductTokens = searchTokens((entry.product || '').replace(/_/g, ' '))
      const entryModelIDs = modelIdentityTokens(entry.product)
      const assetModelIDs = modelIdentityTokens(model)
      const familyProduct = /\b(?:series|family)\b|[/|;]/i.test(entry.product.replaceAll('_', ' '))
      const sameSeries = familyProduct
        ? modelFamilyTokens(entry.product).some((family) =>
            modelFamilyTokens(model).includes(family),
          )
        : false
      const exactOrder = orderIdentity(asset, entry)
      const entryOrderNumber = productOrderNumber(entry)
      const assetOrderNumbers = [asset.orderNumber, asset.partNumber, asset.catalogNumber]
        .map((value) => normalizeKey(text(value)))
        .filter(Boolean)
      if (
        (entryOrderNumber &&
          assetOrderNumbers.length > 0 &&
          !assetOrderNumbers.includes(normalizeKey(entryOrderNumber))) ||
        (entryModelIDs.length > 0 &&
          assetModelIDs.length > 0 &&
          !entryModelIDs.some((identity) =>
            assetModelIDs.some((assetID) => modelIdentityMatches(identity, assetID)),
          ) &&
          !sameSeries &&
          !exactOrder) ||
        (familyProduct && !sameSeries && !productIdentity(model, entry.product) && !exactOrder)
      )
        continue
      const hardwareVendorScore = Math.max(
        similarity(normalizeKey(vendor), entryVendorKey),
        tokenScore(searchTokens(entry.vendor || ''), vendorTokens),
      )
      const osVendor = text(asset.operatingSystemVendor) || (!model ? vendor : '')
      const osVendorScore = Math.max(
        similarity(normalizeKey(osVendor), entryVendorKey),
        tokenScore(searchTokens(entry.vendor || ''), searchTokens(osVendor)),
      )
      const productScore = Math.max(
        ...assetProductKeys.map((key) => similarity(key, entryProductKey)),
        tokenScore(entryProductTokens, productTokens),
      )
      const firmwareProduct = productIdentity(model, entry.product) || exactOrder
      const isFirmware = /(?:^|_)firmware$/.test(entry.product)
      const isSoftware = /(?:^|_)software$/.test(entry.product)
      const osProduct = productIdentity(operatingSystem, entry.product)
      const osCandidate =
        osProduct ||
        (Boolean(operatingSystem) &&
          tokenScore(entryProductTokens, searchTokens(operatingSystem)) === 1)
      const isOS =
        entry.part === 'o' &&
        !isFirmware &&
        osCandidate &&
        (osVendorScore >= VENDOR_SIMILARITY || !text(asset.operatingSystemVendor))
      if (
        (!isOS && hardwareVendorScore < VENDOR_SIMILARITY) ||
        (!exactOrder && productScore < PRODUCT_SIMILARITY)
      )
        continue
      if (!exactOrder && !entryProductTokens.some((token) => distinctiveTokens.includes(token)))
        continue

      const evidence =
        entry.part === 'h'
          ? versionEvidence(asset, 'h')
          : isOS
            ? versionEvidence(asset, 'o')
            : entry.part === 'o' || entry.part === 'a'
              ? [
                  ...(!isSoftware && text(asset.firmwareVersion)
                    ? [{ source: 'firmware version', version: text(asset.firmwareVersion) }]
                    : []),
                  ...(!isFirmware && text(asset.softwareVersion) && entry.part === 'a'
                    ? [{ source: 'software version', version: text(asset.softwareVersion) }]
                    : []),
                  ...(isFirmware && !text(asset.firmwareVersion)
                    ? embeddedVersions(asset.model).map((version) => ({
                        source: 'model',
                        version,
                      }))
                    : []),
                ]
              : []
      if (
        entry.version === '-' &&
        !entry.versionStartIncluding &&
        !entry.versionStartExcluding &&
        !entry.versionEndIncluding &&
        !entry.versionEndExcluding
      )
        continue
      for (const item of evidence) {
        const comparable =
          (entry.versionScheme === 'semver'
            ? /^v?\d+\.\d+\.\d+$/i.test(item.version)
            : entry.versionScheme === 'intdot'
              ? intdotVersionIsComparable(item.version)
              : versionIsComparable(item.version)) &&
          ![
            entry.version,
            entry.versionStartIncluding,
            entry.versionStartExcluding,
            entry.versionEndIncluding,
            entry.versionEndExcluding,
          ]
            .filter((value) => value && value !== '*')
            .some((value) =>
              entry.versionScheme === 'intdot'
                ? !intdotVersionIsComparable(value!)
                : !versionIsComparable(value!),
            )
        if (comparable && !satisfiesConstraint(item.version, entry)) continue
        const supported =
          comparable &&
          !entry.conditional &&
          (candidate.status === 'CSAF' ||
            entry.source === 'CSAF' ||
            entry.simple === true ||
            (!candidate.status && !entry.cpe)) &&
          (entry.part === 'h'
            ? firmwareProduct && item.source === 'hardware version' && metadataIsResolved(asset)
            : isOS
              ? osProduct && osVendorScore >= VENDOR_SIMILARITY && asset.osAccuracy == null
              : firmwareProduct &&
                metadataIsResolved(asset) &&
                (isFirmware ||
                  isSoftware ||
                  !text(asset.softwareVersion) ||
                  !text(asset.firmwareVersion)))
        const score = (exactOrder ? 1 : productScore) + (supported ? 2 : 0)
        if (score > bestProductScore) {
          match = {
            ...(entry.cpe ? { cpe: entry.cpe } : {}),
            constraint: describeConstraint(entry),
            cve: candidate.cve,
            cvssScore: candidate.cvssScore,
            cvssSeverity: candidate.cvssSeverity,
            knownExploited: Boolean(candidate.knownExploited),
            matchedProduct: entry.product,
            matchedVendor: entry.vendor,
            version: item.version,
            versionEvidence: item.source,
            confidence: supported ? 'supported' : 'potential',
            ...(!supported
              ? {
                  reason: !comparable
                    ? 'The recorded and affected versions cannot be compared safely.'
                    : !isOS && !firmwareProduct
                      ? 'An exact product identity is not established.'
                      : entry.conditional
                        ? 'The feed requires additional product or platform conditions.'
                        : entry.cpe && candidate.status !== 'CSAF' && entry.simple !== true
                          ? 'Reimport this NVD entry to verify its applicability conditions.'
                          : isOS && !osProduct
                            ? 'The operating system fingerprint does not establish an exact product.'
                            : isOS && osVendorScore < VENDOR_SIMILARITY
                              ? 'The operating system vendor has not been established.'
                              : isOS && asset.osAccuracy != null
                                ? 'The operating system is based on an unconfirmed fingerprint.'
                                : !isFirmware &&
                                    !isSoftware &&
                                    text(asset.softwareVersion) &&
                                    text(asset.firmwareVersion)
                                  ? 'Firmware and software versions both exist; the affected component is unspecified.'
                                  : 'An exact product identity is not established.',
                }
              : {}),
          }
          bestProductScore = score
        }
        break
      }
    }
    if (match) {
      const exactNotAffected = (array(candidate.csafNotAffected) as AffectedProduct[]).filter(
        (entry) =>
          orderIdentity(asset, entry) ||
          (!/[/|;]/.test(model) && productIdentity(model, entry.product)),
      )
      const excluded =
        exactNotAffected.length > 0
          ? matchAssetVulnerabilities(asset, [
              {
                cve: candidate.cve,
                status: 'CSAF',
                affected: exactNotAffected,
              },
            ]).find(
              (entry) =>
                entry.confidence === 'supported' &&
                entry.versionEvidence === match.versionEvidence &&
                compareVersions(entry.version, match.version) === 0,
            )
          : undefined
      matches.push(
        excluded || candidate.csafNotAffectedIncomplete
          ? {
              ...match,
              confidence: 'potential',
              reason: excluded
                ? 'The catalog has conflicting affected and not-affected product evidence.'
                : 'Some not-affected CSAF products could not be checked.',
            }
          : match,
      )
    }
  }
  return matches
}

/** Indexed lookup terms for one asset: product keys plus distinctive product tokens. */
export const bySeverity = (left: VulnerabilityMatch, right: VulnerabilityMatch): number =>
  Number(right.knownExploited) - Number(left.knownExploited) ||
  (right.cvssScore ?? 0) - (left.cvssScore ?? 0) ||
  left.cve.localeCompare(right.cve)
