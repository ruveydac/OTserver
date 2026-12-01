import { SaxesParser, type SaxesTagPlain } from 'saxes'

import { normalizeMAC, validateIPAddress, validateMACAddress } from '../domain/network'
import { MAX_IMPORT_FILE_SIZE } from './proneta'
import type { ImportedAsset, ImportResult } from './types'

type HostDraft = Partial<ImportedAsset> & {
  hostnameType?: string
  isUp?: boolean
  macAddress?: string
  osMatchFound?: boolean
}

type PortDraft = {
  transport?: string
  port?: number
  state?: string
  protocol?: string
}

export const MAX_NMAP_SERVICES = 2000
export const MAX_NMAP_HOSTS = 2000

const attribute = (tag: SaxesTagPlain, name: string) => {
  const value = tag.attributes[name]
  return value === undefined ? undefined : String(value).trim() || undefined
}

const unixTime = (value: string | undefined) => {
  const seconds = Number(value)
  const date = new Date(seconds * 1000)
  return value && Number.isFinite(date.getTime()) ? date.toISOString() : undefined
}

export const parseNmap = (xml: string): ImportResult => {
  if (!xml.trim()) throw new Error('The XML file is empty.')
  if (Buffer.byteLength(xml, 'utf8') > MAX_IMPORT_FILE_SIZE) {
    throw new Error('The XML file exceeds the 10 MB import limit.')
  }

  const result: ImportResult = { assets: [], warnings: [] }
  const seenMACs = new Set<string>()
  const tags: string[] = []
  let currentHost: HostDraft | undefined
  let currentPort: PortDraft | undefined
  let hostCount = 0
  let serviceCount = 0
  let skippedAssets = 0
  let rootName: string | undefined
  let scanStartedAt: string | undefined

  const parser = new SaxesParser()
  parser.on('error', (error) => {
    throw new Error(`Invalid XML: ${error.message}`)
  })
  parser.on('doctype', (doctype) => {
    if (!/^\s*nmaprun(?:\s+SYSTEM\s+["'][^"']+["'])?\s*$/i.test(doctype)) {
      throw new Error('Only the standard Nmap document type is allowed.')
    }
  })
  parser.on('opentag', (tag) => {
    const name = tag.name.toLowerCase()
    const parent = tags.at(-1)
    const grandparent = tags.at(-2)
    const greatGrandparent = tags.at(-3)
    tags.push(name)

    if (!rootName) {
      rootName = name
      if (name === 'nmaprun' && attribute(tag, 'scanner')?.toLowerCase() === 'nmap') {
        result.sourceVersion = attribute(tag, 'version')
        scanStartedAt = unixTime(attribute(tag, 'start'))
      }
    }

    if (name === 'host' && parent === 'nmaprun') {
      if (++hostCount > MAX_NMAP_HOSTS)
        throw new Error(`Nmap imports are limited to ${MAX_NMAP_HOSTS} host records.`)
      currentHost = { lastSeen: unixTime(attribute(tag, 'endtime')) || scanStartedAt }
    } else if (currentHost && name === 'status' && parent === 'host') {
      currentHost.isUp = attribute(tag, 'state') === 'up'
    } else if (currentHost && name === 'address' && parent === 'host') {
      const address = attribute(tag, 'addr')
      const type = attribute(tag, 'addrtype')?.toLowerCase()
      if (type === 'mac') {
        currentHost.macAddress = address
        currentHost.networkAdapterVendor =
          attribute(tag, 'vendor') || currentHost.networkAdapterVendor
      } else if ((type === 'ipv4' || (!currentHost.ipAddress && type === 'ipv6')) && address) {
        currentHost.ipAddress = address
      }
    } else if (
      currentHost &&
      name === 'hostname' &&
      parent === 'hostnames' &&
      grandparent === 'host'
    ) {
      const hostname = attribute(tag, 'name')
      const type = attribute(tag, 'type')
      if (
        hostname &&
        (!currentHost.name || (type === 'user' && currentHost.hostnameType !== 'user'))
      ) {
        currentHost.name = hostname
        currentHost.hostname = hostname
        currentHost.hostnameType = type
      }
    } else if (currentHost && name === 'osmatch' && parent === 'os' && !currentHost.osMatchFound) {
      currentHost.operatingSystem = attribute(tag, 'name')
      currentHost.osMatchFound = Boolean(currentHost.operatingSystem)
      const accuracy = Number(attribute(tag, 'accuracy'))
      if (Number.isFinite(accuracy)) currentHost.osAccuracy = accuracy
    } else if (currentHost && name === 'osclass' && (parent === 'os' || parent === 'osmatch')) {
      currentHost.operatingSystemVendor ||= attribute(tag, 'vendor')
      if (!currentHost.osMatchFound) {
        currentHost.operatingSystem ||= [attribute(tag, 'osfamily'), attribute(tag, 'osgen')]
          .filter(Boolean)
          .join(' ')
        const accuracy = Number(attribute(tag, 'accuracy'))
        if (Number.isFinite(accuracy)) currentHost.osAccuracy = accuracy
      }
    } else if (currentHost && name === 'port' && parent === 'ports' && grandparent === 'host') {
      const port = attribute(tag, 'portid')
      currentPort = {
        transport: attribute(tag, 'protocol')?.toLowerCase(),
        port: port && /^\d+$/.test(port) ? Number(port) : undefined,
      }
    } else if (
      currentPort &&
      name === 'state' &&
      parent === 'port' &&
      grandparent === 'ports' &&
      greatGrandparent === 'host'
    ) {
      currentPort.state = attribute(tag, 'state')
    } else if (
      currentPort &&
      name === 'service' &&
      parent === 'port' &&
      grandparent === 'ports' &&
      greatGrandparent === 'host'
    ) {
      currentPort.protocol = attribute(tag, 'name')?.slice(0, 256)
    }
  })
  parser.on('closetag', () => {
    const name = tags.at(-1)
    const parent = tags.at(-2)

    if (
      currentHost &&
      currentPort &&
      name === 'port' &&
      parent === 'ports' &&
      tags.at(-3) === 'host'
    ) {
      const { port, protocol, state, transport } = currentPort
      if (
        state === 'open' &&
        (transport === 'tcp' || transport === 'udp') &&
        port !== undefined &&
        Number.isInteger(port) &&
        port >= 0 &&
        port <= 65535
      ) {
        if (++serviceCount > MAX_NMAP_SERVICES)
          throw new Error(`Nmap imports are limited to ${MAX_NMAP_SERVICES} open services.`)
        currentHost.services ||= []
        currentHost.services.push({
          transport,
          port,
          protocol: protocol || 'unknown',
          source: 'nmap',
        })
      }
      currentPort = undefined
    } else if (currentHost && name === 'host' && parent === 'nmaprun') {
      const label = currentHost.name || currentHost.ipAddress || 'Unnamed host'
      const mac = currentHost.macAddress && normalizeMAC(currentHost.macAddress)

      if (!currentHost.isUp) {
        skippedAssets++
        result.warnings.push(`${label} was skipped because the host is not up.`)
      } else if (!mac || validateMACAddress(mac) !== true) {
        skippedAssets++
        result.warnings.push(`${label} was skipped because it has no valid MAC address.`)
        result.unresolved ||= []
        result.unresolved.push({
          fields: currentHost,
          reason: 'No target MAC or qualified physical identity.',
        })
      } else {
        if (currentHost.ipAddress && validateIPAddress(currentHost.ipAddress) !== true) {
          result.warnings.push(`${mac} has an invalid IP address; that value was ignored.`)
          delete currentHost.ipAddress
        }
        const asset: ImportedAsset = {
          ...(currentHost.ipAddress ? { ipAddress: currentHost.ipAddress } : {}),
          ...(currentHost.ipAddress
            ? {
                endpoints: [
                  {
                    macAddress: mac,
                    addresses: [{ address: currentHost.ipAddress }],
                    source: 'nmap',
                  },
                ],
              }
            : {}),
          ...(currentHost.hostname ? { hostname: currentHost.hostname } : {}),
          ...(currentHost.lastSeen ? { lastSeen: currentHost.lastSeen } : {}),
          ...(currentHost.operatingSystem ? { operatingSystem: currentHost.operatingSystem } : {}),
          ...(currentHost.osAccuracy !== undefined ? { osAccuracy: currentHost.osAccuracy } : {}),
          ...(currentHost.networkAdapterVendor
            ? { networkAdapterVendor: currentHost.networkAdapterVendor }
            : {}),
          ...(currentHost.operatingSystemVendor
            ? { operatingSystemVendor: currentHost.operatingSystemVendor }
            : {}),
          ...(currentHost.services?.length
            ? {
                services: currentHost.services.map((service) => ({
                  ...service,
                  address: currentHost!.ipAddress,
                })),
              }
            : {}),
          macAddress: mac,
          name: currentHost.name || currentHost.ipAddress || mac,
          status: 'online',
        }
        asset.observations = [
          {
            fields: { ...asset },
            observedAt: asset.lastSeen || '',
            quality: 'medium',
            source: 'nmap',
          },
        ]
        if (seenMACs.has(mac))
          result.warnings.push(`Duplicate host MAC ${mac} was kept as a separate observation.`)
        seenMACs.add(mac)
        result.assets.push(asset)
      }
      currentHost = undefined
    }

    tags.pop()
  })

  parser.write(xml).close()

  if (rootName !== 'nmaprun' || !result.sourceVersion) {
    throw new Error('This is not a recognized Nmap XML file.')
  }
  result.skippedAssets = skippedAssets
  return result
}
