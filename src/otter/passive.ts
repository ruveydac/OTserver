import { createHash } from 'node:crypto'
import { isIP } from 'node:net'
import {
  APIError,
  createLocalReq,
  type Payload,
  type PayloadRequest,
  type TypedUser,
} from 'payload'
import { inTransaction } from '../integrations/payload/transactions'
import { withRequestContext } from '../integrations/payload/context'
import { relationshipID } from '../access/authorization'
import { idOf, requireWritableAsset } from '../identity/access'
import { normalizeMAC } from '../domain/network'
import { siteBlocksImports } from '../application/importSites'
import { passiveStatusQueued } from '../application/settings'
import { scopedKey } from '../identity/keys'
import type { Asset, NetworkEndpoint, OtterProfile, OtterScanner } from '../payload-types'

export const PASSIVE_CAPABILITY = 'passive-v1'
export const PASSIVE_JOB_TASK = 'passive-status-v1'
// Short-lived idle policy: expiry stops capture even when the scanner misses a poll.
export const OTTER_PASSIVE_POLICY_TTL_MS = 5 * 60_000
export const MAX_PASSIVE_STATUS_BYTES = 256_000
const MAX_PASSIVE_SENDERS = 500
const MAX_PASSIVE_PORTS = 16
const MAX_PASSIVE_ADDRESS_CLAIMS = 8
const MAX_PASSIVE_UNRESOLVED = 256
// The largest report interval is 1,440 minutes; the window and retry age allow
// bounded clock skew and one delayed retry horizon around it.
const MAX_PASSIVE_WINDOW_MS = 26 * 60 * 60_000
const MAX_PASSIVE_RETRY_AGE_MS = 27 * 60 * 60_000
const CLOCK_SKEW_MS = 5 * 60_000
const DEFAULT_PASSIVE_INTERVAL_MINUTES = 60
const MAX_PASSIVE_INTERVAL_MINUTES = 1440
const MAX_PASSIVE_SET_BYTES = 8192
const RETIRED_LIFECYCLES = ['merged', 'replaced', 'retired']

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const macPattern = /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i
const ipv4Pattern = /^(?:\d{1,3}\.){3}\d{1,3}$/
const controlChars = /[\u0000-\u001f\u007f]/
const segmentPattern = /^vlan:(?:0|[1-9][0-9]{0,3})(?:\/(?:0|[1-9][0-9]{0,3}))*$/
const factProtocols = ['cdp', 'lldp', 'profinet-dcp'] as const
const senderProtocols = ['arp', ...factProtocols]

export type PassiveProtocolFlags = {
  arp: boolean
  cdp: boolean
  ioLink: boolean
  lldp: boolean
  profinet: boolean
}

export type PassivePolicy = {
  configurationId: string
  expiresAt: string
  generation: string
  interface: string
  adapterMac?: string
  intervalMinutes: number
  protocols: PassiveProtocolFlags
  ranges: string[]
  version: 1
}

export type PassivePortFact = {
  chassis: { type: string; value: string }
  observedAt: string
  port: { type: string; value: string }
  set: Record<string, unknown>
  source: (typeof factProtocols)[number]
  withdrawn?: boolean
}

export type PassiveAddressClaim = { address: string; observedAt: string }

export type PassiveSender = {
  addresses: PassiveAddressClaim[]
  mac: string
  ports: PassivePortFact[]
  protocols: string[]
  segment: string
  seenAt: string
}

export type PassiveBatch = {
  batchId: string
  configurationId: string
  from: string
  generation: string
  interface: string
  senders: PassiveSender[]
  to: string
  version: 1
}

export type PassiveJobInput = {
  batch: PassiveBatch
  batchID: string
  digest: string
  scannerID: string
  version: 1
}

type PassiveUnresolvedEntry = {
  firstSeen: string
  lastSeen: string
  mac: string
  segment: string
}

const digestOf = (value: unknown) =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value)

const timestamp = (value: unknown): number | undefined => {
  if (typeof value !== 'string' || value.length > 40) return undefined
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) ? parsed : undefined
}

const isoOf = (parsed: number) => new Date(parsed).toISOString()

const requireKeys = (value: Record<string, unknown>, allowed: string[], what: string) => {
  const unknown = Object.keys(value).find((key) => !allowed.includes(key))
  if (unknown) throw new APIError(`Unsupported passive ${what} field: ${unknown}.`, 400)
}

const requireText = (value: unknown, max: number, what: string): string => {
  if (typeof value !== 'string' || !value.trim() || value.length > max || controlChars.test(value))
    throw new APIError(`The passive ${what} is invalid.`, 400)
  return value.trim()
}

// Advertised fact sets stay opaque but bounded so storage and audit remain predictable.
const boundedValue = (value: unknown, depth: number): boolean => {
  if (depth > 8) return false
  if (value === null || typeof value === 'boolean') return true
  if (typeof value === 'number') return Number.isFinite(value)
  if (typeof value === 'string') return value.length <= 2048 && !controlChars.test(value)
  if (Array.isArray(value))
    return value.length <= 32 && value.every((item) => boundedValue(item, depth + 1))
  if (isPlainObject(value))
    return (
      Object.keys(value).length <= 32 &&
      Object.values(value).every((item) => boundedValue(item, depth + 1))
    )
  return false
}

const ipv4Number = (ip: string) =>
  ip.split('.').reduce((total, octet) => total * 256 + Number(octet), 0)

const addressInRange = (address: string, range: string): boolean => {
  const [base, prefixText] = range.split('/')
  if (!ipv4Pattern.test(address) || !ipv4Pattern.test(base)) return false
  if (base.split('.').some((part) => Number(part) > 255) || address.includes(':')) return false
  const prefix = prefixText === undefined ? 32 : Number(prefixText)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return (ipv4Number(address) & mask) === (ipv4Number(base) & mask)
}

/**
 * Resolve the sole configuration authorized for idle passive capture on this
 * scanner's exact site. Returns undefined whenever capture must stay stopped:
 * no negotiated capability, a blocked site, no enabled configuration, ambiguous
 * selection, a disappeared interface, or a changed adapter identity.
 */
export const resolvePassivePolicy = async (
  req: PayloadRequest,
  scanner: OtterScanner,
): Promise<PassivePolicy | undefined> => {
  const capabilities = scanner.capabilities
  if (!Array.isArray(capabilities) || !capabilities.includes(PASSIVE_CAPABILITY)) return undefined
  const siteID = idOf(scanner.site)
  if (!siteID || (await siteBlocksImports(scanner.site, req))) return undefined
  const profiles = await req.payload.find({
    collection: 'otter-profiles',
    depth: 0,
    limit: 64,
    overrideAccess: true,
    pagination: false,
    req,
    where: {
      and: [
        { scanner: { equals: String(scanner.id) } },
        { site: { equals: siteID } },
        { 'configuration.passiveEnabled': { equals: true } },
      ],
    },
  })
  if (profiles.docs.length === 64) return undefined
  let candidates: OtterProfile[] = profiles.docs
  if (!candidates.length) return undefined
  if (candidates.length > 1) {
    const designated = candidates.filter(
      (profile) =>
        isPlainObject(profile.configuration) && profile.configuration.passiveIdle === true,
    )
    // Ambiguous idle selection stops capture until the operator designates one configuration.
    if (designated.length !== 1) return undefined
    candidates = designated
  }
  const profile = candidates[0]
  const config = profile.configuration
  if (!isPlainObject(config)) return undefined

  const adapters = Array.isArray(scanner.networkAdapters)
    ? (scanner.networkAdapters as Array<Record<string, unknown>>)
    : []
  const reportedInterfaces = Array.isArray(scanner.interfaces)
    ? (scanner.interfaces as unknown[]).filter(
        (value): value is string => typeof value === 'string',
      )
    : []
  const adapterNames = adapters
    .map((adapter) => (typeof adapter.name === 'string' ? adapter.name : ''))
    .filter(Boolean)
  const knownInterfaces = reportedInterfaces.length ? reportedInterfaces : adapterNames

  const configuredInterface = typeof config.interface === 'string' ? config.interface.trim() : ''
  let interfaceName = configuredInterface
  let adapterMac: string | undefined
  if (!interfaceName) {
    // Single-adapter fallback; never open every adapter.
    if (adapters.length !== 1) return undefined
    interfaceName = typeof adapters[0].name === 'string' ? adapters[0].name.trim() : ''
    if (!interfaceName) return undefined
    adapterMac =
      typeof adapters[0].macAddress === 'string' ? normalizeMAC(adapters[0].macAddress) : undefined
  }
  if (knownInterfaces.length && !knownInterfaces.includes(interfaceName)) return undefined
  const selectedAdapter = adapters.find((adapter) => adapter.name === interfaceName)
  adapterMac =
    typeof selectedAdapter?.macAddress === 'string'
      ? normalizeMAC(selectedAdapter.macAddress)
      : undefined
  if (!adapterMac) return undefined
  if (typeof config.sourceMac === 'string' && config.sourceMac) {
    const authorized = normalizeMAC(config.sourceMac)
    // The authorized adapter disappearing or changing identity fails closed.
    if (authorized !== adapterMac) return undefined
  }
  if (interfaceName.length > 256) return undefined

  const protocols: PassiveProtocolFlags = {
    arp: config.noArp !== true,
    cdp: config.noCdp !== true,
    ioLink: config.noIoLink !== true,
    lldp: config.noLldp !== true,
    profinet: config.noProfinet !== true,
  }
  const intervalMinutes =
    typeof config.reportMinutes === 'number' &&
    Number.isInteger(config.reportMinutes) &&
    config.reportMinutes >= 1 &&
    config.reportMinutes <= MAX_PASSIVE_INTERVAL_MINUTES
      ? config.reportMinutes
      : DEFAULT_PASSIVE_INTERVAL_MINUTES
  const ranges = Array.isArray(config.targets)
    ? (config.targets as unknown[]).filter((target): target is string => typeof target === 'string')
    : []
  const configurationId = String(profile.id)
  // Stateless generation: any scope or authorization change produces a new value.
  const generation = digestOf({
    adapterMac: adapterMac ?? null,
    configurationId,
    interface: interfaceName,
    intervalMinutes,
    protocols,
    ranges: [...ranges].sort(),
    site: siteID,
  })
  return {
    configurationId,
    ...(adapterMac ? { adapterMac } : {}),
    expiresAt: isoOf(Date.now() + OTTER_PASSIVE_POLICY_TTL_MS),
    generation,
    interface: interfaceName,
    intervalMinutes,
    protocols,
    ranges,
    version: 1,
  }
}

export const passiveIdleResponse = async (req: PayloadRequest, scanner: OtterScanner) => {
  const idle = { action: 'idle' as const, retryAfterSeconds: 30 }
  try {
    const policy = await resolvePassivePolicy(req, scanner)
    return policy ? { ...idle, passive: policy } : idle
  } catch {
    // Passive capture is an idle-time extra; any resolution failure stops capture.
    return idle
  }
}

const protocolAllowed = (protocol: string, policy: PassivePolicy): boolean => {
  const flags: Record<string, boolean> = {
    arp: policy.protocols.arp,
    cdp: policy.protocols.cdp,
    lldp: policy.protocols.lldp,
    'profinet-dcp': policy.protocols.profinet,
  }
  return flags[protocol] === true
}

const validatePort = (
  entry: unknown,
  from: number,
  to: number,
  policy: PassivePolicy,
): PassivePortFact => {
  if (!isPlainObject(entry)) throw new APIError('A passive port fact is invalid.', 400)
  requireKeys(entry, ['chassis', 'observedAt', 'port', 'set', 'source', 'withdrawn'], 'port fact')
  if (
    typeof entry.source !== 'string' ||
    !factProtocols.includes(entry.source as (typeof factProtocols)[number])
  )
    throw new APIError('The passive port source is invalid.', 400)
  if (!protocolAllowed(entry.source, policy))
    throw new APIError(`The ${entry.source} protocol is disabled for this passive policy.`, 400)
  const typedId = (value: unknown, what: string) => {
    if (!isPlainObject(value)) throw new APIError(`The passive port ${what} is invalid.`, 400)
    requireKeys(value, ['type', 'value'], `port ${what}`)
    return {
      type: requireText(value.type, 64, `port ${what} type`),
      value: requireText(value.value, 256, `port ${what} value`),
    }
  }
  const observedAt = timestamp(entry.observedAt)
  if (
    observedAt === undefined ||
    observedAt < from - CLOCK_SKEW_MS ||
    observedAt > to + CLOCK_SKEW_MS
  )
    throw new APIError('The passive port time is invalid.', 400)
  if (entry.withdrawn !== undefined && typeof entry.withdrawn !== 'boolean')
    throw new APIError('The passive port withdrawal is invalid.', 400)
  if (
    !isPlainObject(entry.set) ||
    !boundedValue(entry.set, 0) ||
    JSON.stringify(entry.set).length > MAX_PASSIVE_SET_BYTES
  )
    throw new APIError('The passive port facts are invalid.', 400)
  return {
    chassis: typedId(entry.chassis, 'chassis'),
    observedAt: isoOf(observedAt),
    port: typedId(entry.port, 'port'),
    set: entry.set,
    source: entry.source as PassivePortFact['source'],
    ...(entry.withdrawn === true ? { withdrawn: true } : {}),
  }
}

const validateSender = (
  entry: unknown,
  from: number,
  to: number,
  policy: PassivePolicy,
): PassiveSender => {
  if (!isPlainObject(entry)) throw new APIError('A passive sender is invalid.', 400)
  requireKeys(entry, ['addresses', 'mac', 'ports', 'protocols', 'seenAt', 'segment'], 'sender')
  if (typeof entry.mac !== 'string' || !macPattern.test(entry.mac))
    throw new APIError('The passive sender MAC is invalid.', 400)
  const mac = normalizeMAC(entry.mac)
  const macBytes = mac.split(':').map((byte) => Number.parseInt(byte, 16))
  if (
    macBytes[0] & 1 ||
    macBytes.every((byte) => byte === 0) ||
    macBytes.every((byte) => byte === 255)
  )
    throw new APIError('The passive sender MAC is invalid.', 400)
  let segment = ''
  if (entry.segment === 'unknown' || entry.segment === 'untagged') segment = entry.segment
  else if (typeof entry.segment === 'string') {
    const match = segmentPattern.exec(entry.segment)
    const vlanIDs = match ? entry.segment.slice(5).split('/').map(Number) : []
    if (!match || vlanIDs.length > 2 || vlanIDs.some((vlan) => vlan > 4094))
      throw new APIError('The passive sender segment is invalid.', 400)
    segment = entry.segment
  } else throw new APIError('The passive sender segment is invalid.', 400)

  const seenAt = timestamp(entry.seenAt)
  if (seenAt === undefined || seenAt < from - CLOCK_SKEW_MS || seenAt > to + CLOCK_SKEW_MS)
    throw new APIError('The passive sender time is invalid.', 400)

  if (
    !Array.isArray(entry.protocols) ||
    entry.protocols.length === 0 ||
    entry.protocols.length > 6 ||
    new Set(entry.protocols).size !== entry.protocols.length
  )
    throw new APIError('The passive sender protocols are invalid.', 400)
  for (const protocol of entry.protocols as unknown[]) {
    if (
      typeof protocol !== 'string' ||
      !senderProtocols.includes(protocol as (typeof senderProtocols)[number])
    )
      throw new APIError('The passive sender protocols are invalid.', 400)
    if (!protocolAllowed(protocol, policy))
      throw new APIError(`The ${protocol} protocol is disabled for this passive policy.`, 400)
  }

  // Ordinary activity needs only the sender entry; port and address lists are optional.
  if (
    entry.ports !== undefined &&
    (!Array.isArray(entry.ports) || entry.ports.length > MAX_PASSIVE_PORTS)
  )
    throw new APIError('The passive port list is invalid.', 400)
  const ports = Array.isArray(entry.ports)
    ? entry.ports.map((port) => validatePort(port, from, to, policy))
    : []

  if (
    entry.addresses !== undefined &&
    (!Array.isArray(entry.addresses) || entry.addresses.length > MAX_PASSIVE_ADDRESS_CLAIMS)
  )
    throw new APIError('The passive address list is invalid.', 400)
  const addresses = Array.isArray(entry.addresses)
    ? entry.addresses.map((claim) => {
        if (!isPlainObject(claim)) throw new APIError('A passive address claim is invalid.', 400)
        requireKeys(claim, ['address', 'observedAt'], 'address claim')
        const address = requireText(claim.address, 64, 'address claim')
        if (isIP(address) === 0) throw new APIError('The passive address claim is invalid.', 400)
        const observedAt = timestamp(claim.observedAt)
        if (
          observedAt === undefined ||
          observedAt < from - CLOCK_SKEW_MS ||
          observedAt > to + CLOCK_SKEW_MS
        )
          throw new APIError('The passive address claim time is invalid.', 400)
        return { address, observedAt: isoOf(observedAt) }
      })
    : []

  return {
    addresses,
    mac,
    ports,
    protocols: [...(entry.protocols as string[])],
    segment,
    seenAt: isoOf(seenAt),
  }
}

/**
 * Validate one bounded status report against the scanner's current policy and
 * normalize it into a canonical batch. The digest covers the normalized batch so
 * an immutable retry with identical content deduplicates even across formatting.
 */
export const validatePassiveStatus = (
  body: Record<string, unknown>,
  policy: PassivePolicy,
  now: Date,
): { batch: PassiveBatch; digest: string } => {
  requireKeys(
    body,
    ['batchId', 'configurationId', 'from', 'generation', 'interface', 'senders', 'to', 'version'],
    'status',
  )
  if (body.version !== 1) throw new APIError('Unsupported passive status version.', 400)
  const batchId = requireText(body.batchId, 64, 'batch ID')
  if (!uuidPattern.test(batchId)) throw new APIError('The passive batch ID is invalid.', 400)
  const configurationId = requireText(body.configurationId, 128, 'configuration ID')
  const generation = requireText(body.generation, 128, 'policy generation')
  const interfaceName = requireText(body.interface, 256, 'interface')
  // Policy races fail closed: the client must re-poll for the current scope.
  if (
    configurationId !== policy.configurationId ||
    generation !== policy.generation ||
    interfaceName !== policy.interface
  )
    throw new APIError('The reported passive policy no longer matches this scanner.', 403)

  const from = timestamp(body.from)
  const to = timestamp(body.to)
  if (from === undefined || to === undefined)
    throw new APIError('The passive capture window is invalid.', 400)
  if (from >= to) throw new APIError('The passive capture window is invalid.', 400)
  if (to - from > MAX_PASSIVE_WINDOW_MS)
    throw new APIError('The passive capture window is too large.', 400)
  if (to > now.getTime() + CLOCK_SKEW_MS)
    throw new APIError('The passive capture window is in the future.', 400)
  if (to < now.getTime() - MAX_PASSIVE_RETRY_AGE_MS)
    throw new APIError('The passive batch is too old to apply.', 400)

  if (!Array.isArray(body.senders) || body.senders.length > MAX_PASSIVE_SENDERS)
    throw new APIError('The passive sender list is invalid.', 400)
  const senders = (body.senders as unknown[]).map((entry) =>
    validateSender(entry, from, to, policy),
  )
  const senderKeys = new Set<string>()
  for (const sender of senders) {
    const key = `${sender.mac}|${sender.segment}`
    if (senderKeys.has(key)) throw new APIError('The passive batch repeats a sender.', 400)
    senderKeys.add(key)
    const portKeys = new Set<string>()
    for (const port of sender.ports) {
      const portKey = `${port.source}|${port.chassis.type}|${port.chassis.value}|${port.port.type}|${port.port.value}`
      if (portKeys.has(portKey)) throw new APIError('The passive batch repeats a port fact.', 400)
      portKeys.add(portKey)
    }
  }

  const batch: PassiveBatch = {
    batchId: batchId.toLowerCase(),
    configurationId,
    from: isoOf(from),
    generation,
    interface: interfaceName,
    senders,
    to: isoOf(to),
    version: 1,
  }
  return { batch, digest: digestOf(batch) }
}

type PassiveApplyResult = {
  assetsAdvanced: number
  endpointsUpdated: number
  factsWritten: number
  unresolvedUpdated: boolean
}

/**
 * Apply one accepted batch through audited inventory writes. Capture time is
 * compared per fact, so an older queued report never overwrites newer evidence
 * from a scan or another report. Silence never infers offline, and a report that
 * changes nothing writes no inventory history.
 */
export const applyPassiveBatch = async (
  req: PayloadRequest,
  scanner: OtterScanner,
  policy: PassivePolicy,
  batch: PassiveBatch,
): Promise<PassiveApplyResult> => {
  const scannerID = String(scanner.id)
  const siteID = idOf(scanner.site)
  const result: PassiveApplyResult = {
    assetsAdvanced: 0,
    endpointsUpdated: 0,
    factsWritten: 0,
    unresolvedUpdated: false,
  }
  const assetByID = new Map<string, Asset>()
  const assetCaptures = new Map<string, number>()
  const endpointUpdates = new Map<
    string,
    { capture: number; doc: NetworkEndpoint; primary: boolean }
  >()
  const endpointClaims = new Map<string, Set<string>>()
  const addressClaimOwners = new Map<string, string>()
  const conflictingClaims = new Set<string>()
  const unresolvedSenders: Array<{ mac: string; segment: string; seenAt: string }> = []

  for (const sender of batch.senders) {
    const capture = Math.max(
      Date.parse(sender.seenAt),
      ...sender.ports.map((port) => Date.parse(port.observedAt)),
      ...sender.addresses.map((claim) => Date.parse(claim.observedAt)),
    )
    // Resolve endpoint ownership as of the observation; unknown senders stay site-scoped.
    const endpoints = await req.payload.find({
      collection: 'network-endpoints',
      depth: 0,
      limit: 1000,
      overrideAccess: false,
      pagination: false,
      req,
      where: {
        and: [
          { site: { equals: siteID } },
          { macAddress: { equals: sender.mac } },
          { endedAt: { exists: false } },
        ],
      },
    })
    const assetIDs = new Set(endpoints.docs.map((endpoint) => idOf(endpoint.asset)).filter(Boolean))
    let knownAssetID = ''
    if (assetIDs.size === 1) {
      const candidateID = [...assetIDs][0]
      let asset: Asset | undefined
      try {
        asset = await requireWritableAsset(candidateID, req)
      } catch {
        // A trashed or unreadable asset leaves its sender unresolved instead of failing the batch.
      }
      if (asset && (!asset.lifecycle || !RETIRED_LIFECYCLES.includes(asset.lifecycle))) {
        knownAssetID = candidateID
        assetByID.set(candidateID, asset)
        const previous = assetCaptures.get(candidateID)
        if (previous === undefined || capture > previous) assetCaptures.set(candidateID, capture)
      }
    }
    if (knownAssetID) {
      // Advance the sender's endpoint(s); the most recently seen binding owns IP claims.
      let primary = endpoints.docs[0]
      for (const endpoint of endpoints.docs) {
        const entry = endpointUpdates.get(String(endpoint.id))
        if (!entry || capture > entry.capture)
          endpointUpdates.set(String(endpoint.id), { capture, doc: endpoint, primary: false })
        if (!primary || Date.parse(endpoint.lastSeen || '') >= Date.parse(primary.lastSeen || ''))
          primary = endpoint
      }
      if (primary) endpointUpdates.get(String(primary.id))!.primary = true
      for (const claim of sender.addresses) {
        // Only scan-scope addresses bind; advertised addresses outside scope are references.
        if (!policy.ranges.some((range) => addressInRange(claim.address, range))) continue
        const held = await req.payload.find({
          collection: 'network-endpoints',
          depth: 0,
          limit: 1000,
          overrideAccess: false,
          pagination: false,
          req,
          where: {
            and: [
              { site: { equals: siteID } },
              { 'addresses.address': { equals: claim.address } },
              { endedAt: { exists: false } },
            ],
          },
        })
        // A claim held by any other endpoint never moves; same-owner bindings already exist.
        if (held.docs.some((endpoint) => idOf(endpoint.asset) !== knownAssetID)) continue
        if (conflictingClaims.has(claim.address)) continue
        const previousOwner = addressClaimOwners.get(claim.address)
        if (previousOwner && previousOwner !== knownAssetID) {
          conflictingClaims.add(claim.address)
          for (const claims of endpointClaims.values()) claims.delete(claim.address)
          continue
        }
        addressClaimOwners.set(claim.address, knownAssetID)
        const primaryID = String(primary!.id)
        const primaryLastSeen = Date.parse(primary!.lastSeen || '')
        if (Number.isFinite(primaryLastSeen) && Date.parse(claim.observedAt) <= primaryLastSeen)
          continue
        if (primary!.addresses?.some((entry) => entry?.address === claim.address)) continue
        const claims = endpointClaims.get(primaryID) || new Set<string>()
        claims.add(claim.address)
        endpointClaims.set(primaryID, claims)
      }
    } else {
      unresolvedSenders.push({ mac: sender.mac, segment: sender.segment, seenAt: sender.seenAt })
    }

    for (const port of sender.ports) {
      const factKey = scopedKey(
        'otter-passive-fact',
        scannerID,
        sender.mac,
        sender.segment,
        port.source,
        port.chassis.type,
        port.chassis.value,
        port.port.type,
        port.port.value,
      )
      const existing = await req.payload.find({
        collection: 'otter-passive-facts',
        depth: 0,
        limit: 1,
        overrideAccess: true,
        pagination: false,
        req,
        where: { factKey: { equals: factKey } },
      })
      const doc = existing.docs[0]
      const observedAt = Date.parse(port.observedAt)
      const lastSeen = doc?.lastSeen ? Date.parse(doc.lastSeen) : Number.NaN
      // Per-fact capture-time comparison keeps newer evidence from being rolled back.
      if (doc && Number.isFinite(lastSeen) && observedAt <= lastSeen) continue
      if (doc) {
        await req.payload.update({
          collection: 'otter-passive-facts',
          id: String(doc.id),
          data: {
            facts: { ...(isPlainObject(doc.facts) ? doc.facts : {}), ...port.set },
            lastSeen: port.observedAt,
            withdrawn: port.withdrawn === true,
          },
          overrideAccess: true,
          req,
        })
      } else {
        await req.payload.create({
          collection: 'otter-passive-facts',
          data: {
            chassisId: `${port.chassis.type}:${port.chassis.value}`,
            configuration: policy.configurationId,
            factKey,
            facts: port.set,
            firstSeen: port.observedAt,
            interface: policy.interface,
            lastSeen: port.observedAt,
            portId: `${port.port.type}:${port.port.value}`,
            protocol: port.source,
            scanner: scannerID,
            segment: sender.segment,
            senderMac: sender.mac,
            site: siteID,
            withdrawn: port.withdrawn === true,
          },
          overrideAccess: true,
          req,
        })
      }
      result.factsWritten++
    }
  }

  for (const [assetID, capture] of assetCaptures) {
    const asset = assetByID.get(assetID)!
    const current = Date.parse(asset.lastSeen || '')
    if (!Number.isFinite(current) || capture > current) {
      await req.payload.update({
        collection: 'assets',
        context: { assetImport: true },
        id: assetID,
        data: { lastSeen: isoOf(capture) },
        overrideAccess: false,
        req,
      })
      result.assetsAdvanced++
    }
  }

  for (const [endpointID, entry] of endpointUpdates) {
    const data: Record<string, unknown> = {}
    const current = Date.parse(entry.doc.lastSeen || '')
    if (!Number.isFinite(current) || entry.capture > current) data.lastSeen = isoOf(entry.capture)
    const claims = endpointClaims.get(endpointID)
    if (claims?.size) {
      const existing = Array.isArray(entry.doc.addresses) ? entry.doc.addresses : []
      const held = new Set(
        existing.map((address) =>
          address && typeof address.address === 'string' ? address.address : '',
        ),
      )
      const additions = [...claims]
        .filter((address) => !held.has(address))
        .map((address) => ({ address }))
      if (additions.length) data.addresses = [...existing, ...additions]
    }
    if (Object.keys(data).length) {
      await req.payload.update({
        collection: 'network-endpoints',
        context: { assetImport: true },
        id: endpointID,
        data,
        overrideAccess: false,
        req,
      })
      result.endpointsUpdated++
    }
  }

  result.unresolvedUpdated = await applyUnresolvedObservations(
    req,
    scanner,
    siteID,
    unresolvedSenders,
  )
  return result
}

/**
 * Merge site-scoped unresolved observations for senders that could not be tied
 * to a known asset. Entries coalesce by sender MAC and segment, evict oldest
 * first, and drop once the MAC resolves to an endpoint in this site. This is
 * the only inventory state written for unknown senders; no asset is invented.
 */
const applyUnresolvedObservations = async (
  req: PayloadRequest,
  scanner: OtterScanner,
  siteID: string,
  senders: Array<{ mac: string; segment: string; seenAt: string }>,
): Promise<boolean> => {
  if (!senders.length) return false
  const previous = (
    Array.isArray(scanner.passiveUnresolved) ? (scanner.passiveUnresolved as unknown[]) : []
  ).flatMap((entry): PassiveUnresolvedEntry[] => {
    if (!isPlainObject(entry)) return []
    const { firstSeen, lastSeen, mac, segment } = entry
    if (
      typeof mac !== 'string' ||
      typeof segment !== 'string' ||
      typeof firstSeen !== 'string' ||
      typeof lastSeen !== 'string'
    )
      return []
    return [{ firstSeen, lastSeen, mac, segment }]
  })
  const merged = new Map<string, PassiveUnresolvedEntry>()
  for (const entry of previous) merged.set(`${entry.mac}|${entry.segment}`, entry)
  for (const sender of senders) {
    const key = `${sender.mac}|${sender.segment}`
    const existing = merged.get(key)
    merged.set(key, {
      firstSeen: existing?.firstSeen || sender.seenAt,
      lastSeen:
        existing && Date.parse(existing.lastSeen) > Date.parse(sender.seenAt)
          ? existing.lastSeen
          : sender.seenAt,
      mac: sender.mac,
      segment: sender.segment,
    })
  }
  // One batched lookup drops entries whose MAC has since become a known endpoint.
  const macs = [...new Set([...merged.values()].map((entry) => entry.mac))]
  const resolved = await req.payload.find({
    collection: 'network-endpoints',
    depth: 0,
    limit: 4096,
    overrideAccess: true,
    pagination: false,
    req,
    where: {
      and: [
        { site: { equals: siteID } },
        { macAddress: { in: macs } },
        { endedAt: { exists: false } },
      ],
    },
  })
  const resolvedMacs = new Set<string>()
  if (resolved.docs.length < 4096) {
    const owners = new Map<string, Set<string>>()
    for (const endpoint of resolved.docs) {
      const mac = String(endpoint.macAddress || '')
      const assetID = idOf(endpoint.asset)
      if (!mac || !assetID) continue
      const assetIDs = owners.get(mac) || new Set<string>()
      assetIDs.add(assetID)
      owners.set(mac, assetIDs)
    }
    for (const [mac, assetIDs] of owners) {
      if (assetIDs.size !== 1) continue
      const assetID = [...assetIDs][0]
      try {
        const asset = await requireWritableAsset(assetID, req)
        if (!asset.lifecycle || !RETIRED_LIFECYCLES.includes(asset.lifecycle)) resolvedMacs.add(mac)
      } catch {
        // An unreadable or trashed asset does not resolve a passive observation.
      }
    }
  }
  const entries = [...merged.values()]
    .filter((entry) => !resolvedMacs.has(entry.mac))
    .sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen))
    .slice(0, MAX_PASSIVE_UNRESOLVED)
  const normalized = previous
    .filter((entry) => !resolvedMacs.has(entry.mac))
    .sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen))
    .slice(0, MAX_PASSIVE_UNRESOLVED)
  // A report that changes nothing must write no inventory history.
  if (JSON.stringify(entries) === JSON.stringify(normalized)) return false
  await req.payload.update({
    collection: 'otter-scanners',
    context: { otterScannerUpdate: true },
    id: scanner.id,
    overrideAccess: true,
    req,
    data: { passiveUnresolved: entries },
  })
  return true
}

/**
 * Worker execution for one queued passive batch. The receipt slot is rechecked
 * inside the apply transaction, so a lost response, a revoked credential, a
 * changed policy, or a duplicate delivery never double-applies evidence.
 */
export const executePassiveStatus = async (payload: Payload, input: PassiveJobInput) => {
  if (
    input.version !== 1 ||
    typeof input.scannerID !== 'string' ||
    !input.scannerID ||
    typeof input.batchID !== 'string' ||
    typeof input.digest !== 'string' ||
    !isPlainObject(input.batch) ||
    (input.batch as PassiveBatch).version !== 1
  )
    throw new APIError('Unsupported passive job input.', 400)
  const batch = input.batch as PassiveBatch
  const scanner = await payload.findByID({
    collection: 'otter-scanners',
    depth: 0,
    disableErrors: true,
    id: input.scannerID,
    overrideAccess: true,
  })
  const credentialExpiresAt = Date.parse(scanner?.credentialExpiresAt || '')
  if (
    !scanner?.enabled ||
    !scanner.credentialHash ||
    !Number.isFinite(credentialExpiresAt) ||
    credentialExpiresAt <= Date.now()
  )
    throw new APIError('Executing Otter scanner is missing, disabled, or expired.', 403)
  if (scanner.passiveAppliedAt && scanner.passiveBatchId === input.batchID) return
  if (scanner.passiveBatchId !== input.batchID || scanner.passiveBatchDigest !== input.digest)
    throw new APIError('The passive receipt slot has moved on.', 409)
  const siteID = String(relationshipID(scanner.site) || '')
  if (!siteID) throw new APIError('Otter scanner site is missing.', 403)
  const req = await createLocalReq(
    {
      context: {
        assetImport: true,
        otterImportAuthorized: true,
        otterScannerID: String(scanner.id),
        otterScannerSiteID: siteID,
        otterScannerUpdate: true,
      },
      user: {
        collection: 'users',
        email: `otter-${scanner.id}@otter.invalid`,
        id: `otter:${scanner.id}`,
        otterScannerID: String(scanner.id),
        role: null,
      } as unknown as TypedUser,
    },
    payload,
  )
  const releaseReceipt = async () =>
    inTransaction(req, async () => {
      const current = await payload.findByID({
        collection: 'otter-scanners',
        depth: 0,
        disableErrors: true,
        id: scanner.id,
        overrideAccess: true,
        req,
      })
      if (!current || current.passiveBatchId !== input.batchID || current.passiveAppliedAt) return
      await payload.update({
        collection: 'otter-scanners',
        context: { otterScannerUpdate: true },
        id: current.id,
        overrideAccess: true,
        req,
        data: {
          passiveAppliedAt: null,
          passiveBatchDigest: null,
          passiveBatchId: null,
          passiveBatchReceivedAt: null,
        },
      })
    })
  if (await siteBlocksImports(scanner.site, req)) {
    await releaseReceipt()
    return
  }
  const policy = await resolvePassivePolicy(req, scanner)
  if (
    !policy ||
    policy.configurationId !== batch.configurationId ||
    policy.generation !== batch.generation ||
    policy.interface !== batch.interface
  ) {
    await releaseReceipt()
    return
  }
  // Recheck the capture window so a queued retry never applies an expired report.
  if (Date.parse(batch.to) < Date.now() - MAX_PASSIVE_RETRY_AGE_MS) {
    await releaseReceipt()
    return
  }
  await inTransaction(req, async () => {
    const current = await payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      disableErrors: true,
      id: scanner.id,
      overrideAccess: true,
      req,
    })
    if (current?.passiveAppliedAt && current.passiveBatchId === input.batchID) return
    if (
      !current ||
      current.passiveBatchId !== input.batchID ||
      current.passiveBatchDigest !== input.digest
    )
      throw new APIError('The passive receipt slot has moved on.', 409)
    const expiresAt = Date.parse(current.credentialExpiresAt || '')
    const currentPolicy = await resolvePassivePolicy(req, current)
    if (
      !current.enabled ||
      !current.credentialHash ||
      current.credentialHash !== scanner.credentialHash ||
      !Number.isFinite(expiresAt) ||
      expiresAt <= Date.now() ||
      idOf(current.site) !== siteID ||
      !currentPolicy ||
      currentPolicy.configurationId !== batch.configurationId ||
      currentPolicy.generation !== batch.generation ||
      currentPolicy.interface !== batch.interface ||
      Date.parse(batch.to) < Date.now() - MAX_PASSIVE_RETRY_AGE_MS
    ) {
      await payload.update({
        collection: 'otter-scanners',
        context: { otterScannerUpdate: true },
        id: current.id,
        overrideAccess: true,
        req,
        data: {
          passiveAppliedAt: null,
          passiveBatchDigest: null,
          passiveBatchId: null,
          passiveBatchReceivedAt: null,
        },
      })
      return
    }
    await applyPassiveBatch(req, current, currentPolicy, batch)
    await payload.update({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      id: current.id,
      overrideAccess: true,
      req,
      data: { passiveAppliedAt: new Date().toISOString() },
    })
  })
}

/**
 * Ingress for POST /api/otter/v1/passive-status. The receipt slot is written
 * before the batch is queued or applied, so a lost response can be retried with
 * the same batch ID, and the acknowledgment only follows durable acceptance:
 * 202 for queued delivery, 200 for an inline commit. The batch body stays in
 * the job input; the scanner carries only the bounded receipt and unresolved
 * observations, never the request contents in audit history.
 */
export const receivePassiveStatus = async (
  req: PayloadRequest,
  scanner: OtterScanner,
  raw: Record<string, unknown>,
): Promise<{ body: Record<string, unknown>; status: number }> => {
  const policy = await resolvePassivePolicy(req, scanner)
  if (!policy)
    throw new APIError('Passive capture is not authorized for this scanner and site.', 403, {
      code: 'PASSIVE_NOT_AUTHORIZED',
    })
  const { batch, digest } = validatePassiveStatus(raw, policy, new Date())
  const queued = await passiveStatusQueued(req.payload, req)
  return inTransaction(req, async () => {
    const current = await req.payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      disableErrors: true,
      id: scanner.id,
      overrideAccess: true,
      req,
    })
    if (
      !current?.enabled ||
      !current.credentialHash ||
      current.credentialHash !== scanner.credentialHash ||
      !Number.isFinite(Date.parse(current.credentialExpiresAt || '')) ||
      Date.parse(current.credentialExpiresAt || '') <= Date.now() ||
      idOf(current.site) !== idOf(scanner.site)
    )
      throw new APIError('Passive capture is no longer authorized for this scanner.', 403, {
        code: 'PASSIVE_NOT_AUTHORIZED',
      })
    const currentPolicy = await resolvePassivePolicy(req, current)
    if (
      !currentPolicy ||
      currentPolicy.configurationId !== batch.configurationId ||
      currentPolicy.generation !== batch.generation ||
      currentPolicy.interface !== batch.interface
    )
      throw new APIError('The reported passive policy no longer matches this scanner.', 403, {
        code: 'PASSIVE_NOT_AUTHORIZED',
      })
    if (current.passiveBatchId === batch.batchId) {
      if (current.passiveBatchDigest !== digest)
        throw new APIError('The passive batch ID was reused with different content.', 409)
      // An applied receipt acknowledges a lost-response retry without any writes;
      // a pending receipt acknowledges the same batch once instead of queueing it twice.
      return {
        body: { duplicate: true, status: 'accepted' },
        status: current.passiveAppliedAt ? 200 : 202,
      }
    }
    if (current.passiveBatchId && !current.passiveAppliedAt)
      throw new APIError('The previous passive batch is still being applied.', 429)
    await req.payload.update({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      id: current.id,
      overrideAccess: true,
      req,
      data: {
        passiveAppliedAt: null,
        passiveBatchDigest: digest,
        passiveBatchId: batch.batchId,
        passiveBatchReceivedAt: new Date().toISOString(),
      },
    })
    if (queued) {
      await req.payload.jobs.queue({
        input: {
          batch,
          batchID: batch.batchId,
          digest,
          scannerID: String(current.id),
          version: 1,
        },
        queue: 'imports',
        req,
        task: PASSIVE_JOB_TASK,
      })
      return { body: { queued: true, status: 'accepted' }, status: 202 }
    }
    // With the queue disabled the report is applied inline; it is never discarded.
    await withRequestContext(req, { assetImport: true, otterImportAuthorized: true }, () =>
      applyPassiveBatch(req, current, currentPolicy, batch),
    )
    await req.payload.update({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      id: current.id,
      overrideAccess: true,
      req,
      data: { passiveAppliedAt: new Date().toISOString() },
    })
    return { body: { queued: false, status: 'accepted' }, status: 200 }
  })
}
