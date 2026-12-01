import { randomBytes, randomUUID } from 'node:crypto'
import { createLocalReq, getPayload, type Payload } from 'payload'
import { beforeAll, describe, expect, it } from 'vitest'

import config from '@/payload.config'
import { inventoryQualityRows, inventoryQualitySummary } from '@/application/inventoryQuality'
import { exportInventoryCSV } from '@/collections/InventoryExport'
import { assessInventory, inventoryPriorityFields } from '@/domain/inventoryQuality'
import { ensureAssetClass } from '@/collections/AssetClasses'
import { siteTypeID } from '../siteType'

let payload: Payload

beforeAll(async () => {
  payload = await getPayload({ config })
})

describe('inventory field quality', () => {
  it('does not treat a default class, blank exception, or conflicting criticality as documented', () => {
    const statuses = assessInventory(
      {
        assetClass: 'class',
        fieldProvenance: { assetClass: { source: 'default' } },
        inventoryNotApplicable: [
          { field: 'hostname', reason: 'No IP stack' },
          { field: 'macAddress', reason: ' ' },
        ],
      },
      2,
      false,
    )
    expect(statuses.assetClass).toBe('missing')
    expect(statuses.hostname).toBe('not-applicable')
    expect(statuses.macAddress).toBe('missing')
    expect(statuses.criticality).toBe('conflict')
    expect(statuses.services).toBe('missing')
    expect(inventoryPriorityFields).toHaveLength(14)
  })

  it('keeps existing custom values, scopes the KPI and export, and keeps virtual systems separate', async () => {
    const ids: {
      sites: string[]
      assets: string[]
      virtual: string[]
      imports: string[]
      fields: string[]
      tags: string[]
      classes: string[]
      role?: string
      user?: string
    } = {
      sites: [],
      assets: [],
      virtual: [],
      imports: [],
      fields: [],
      tags: [],
      classes: [],
    }
    try {
      const type = await siteTypeID(payload)
      const site = await payload.create({
        collection: 'sites',
        data: { name: `Quality ${randomUUID()}`, type },
      })
      const other = await payload.create({
        collection: 'sites',
        data: { name: `Private ${randomUUID()}`, type },
      })
      ids.sites.push(site.id, other.id)
      const role = await payload.create({
        collection: 'user-roles',
        data: {
          name: `Quality writer ${randomUUID()}`,
          permissions: [{ site: site.id, access: 'read-write' }],
        },
      })
      ids.role = role.id
      const user = await payload.create({
        collection: 'users',
        data: {
          email: `quality-${randomUUID()}@example.test`,
          name: 'Quality writer',
          password: randomUUID(),
          role: role.id,
        },
      })
      ids.user = user.id
      const field = await payload.create({
        collection: 'asset-fields',
        data: {
          label: `Existing hostname ${randomUUID()}`,
          type: 'text',
          inventoryEquivalent: 'hostname',
        },
      })
      ids.fields.push(field.id)
      const assetClass = await ensureAssetClass(payload, 'plc')
      const criticality = await payload.find({
        collection: 'tags',
        where: { systemKey: { equals: 'criticality-high' } },
      })
      const asset = await payload.create({
        collection: 'assets',
        overrideAccess: false,
        user,
        data: {
          name: 'Visible quality PLC',
          site: site.id,
          status: 'unknown',
          assetClass: assetClass.id,
          assetNumber: '=EQ-42',
          hostname: 'plc.example',
          customFields: { [field.id]: 'existing value' },
          deviceLogging: 'Syslog to OT collector',
          deviceAccounts: 'Operations and maintenance roles',
          manualTags: [criticality.docs[0].id],
          inventoryNotApplicable: [{ field: 'macAddress', reason: 'Serial-only instrument' }],
        },
      })
      ids.assets.push(asset.id)
      const foreign = await payload.create({
        collection: 'assets',
        data: {
          name: 'Private quality PLC',
          site: other.id,
          status: 'unknown',
          assetClass: assetClass.id,
        },
      })
      ids.assets.push(foreign.id)
      const virtualClass = await payload.create({
        collection: 'asset-classes',
        data: { name: `Virtual class ${randomUUID()}`, assignmentPriority: 100 },
      })
      ids.classes.push(virtualClass.id)
      const virtualTag = await payload.create({
        collection: 'tags',
        data: { name: `Virtual tag ${randomUUID()}`, color: '#555555', manual: true },
      })
      ids.tags.push(virtualTag.id)
      const virtual = await payload.create({
        collection: 'virtual-systems',
        overrideAccess: false,
        user,
        data: {
          name: 'Virtual HMI',
          site: site.id,
          assetClass: virtualClass.id,
          manualTags: [virtualTag.id],
          customFields: { [field.id]: 'hmi.example' },
          hypervisor: 'Hypervisor A',
          hypervisorLocation: 'Cluster 1',
          services: [{ port: 443, protocol: 'https', transport: 'tcp' }],
          vlans: [{ interface: 'eth0', idNumber: 40 }],
        },
      })
      ids.virtual.push(virtual.id)
      for (const idNumber of [-1, 4096, 1.5]) {
        await expect(
          payload.update({
            collection: 'virtual-systems',
            id: virtual.id,
            data: { vlans: [{ interface: 'eth0', idNumber }] },
            overrideAccess: false,
            user,
          }),
        ).rejects.toThrow()
      }
      for (const port of [-1, 65536, 1.5]) {
        await expect(
          payload.update({
            collection: 'virtual-systems',
            id: virtual.id,
            data: { services: [{ transport: 'tcp', protocol: 'https', port }] },
            overrideAccess: false,
            user,
          }),
        ).rejects.toThrow()
      }
      await expect(payload.delete({ collection: 'tags', id: virtualTag.id })).rejects.toThrow(
        'affected virtual systems',
      )
      await expect(
        payload.delete({ collection: 'asset-classes', id: virtualClass.id }),
      ).rejects.toThrow('affected virtual systems')
      const physicalClass = await payload.create({
        collection: 'asset-classes',
        data: { name: `Archived class ${randomUUID()}`, assignmentPriority: 100 },
      })
      ids.classes.push(physicalClass.id)
      const physicalTag = await payload.create({
        collection: 'tags',
        data: { name: `Archived tag ${randomUUID()}`, color: '#555555', manual: true },
      })
      ids.tags.push(physicalTag.id)
      const archivedAsset = await payload.create({
        collection: 'assets',
        data: {
          name: 'Archived physical asset',
          site: site.id,
          assetClass: physicalClass.id,
          manualTags: [physicalTag.id],
          status: 'unknown',
        },
      })
      ids.assets.push(archivedAsset.id)
      await payload.update({
        collection: 'assets',
        id: archivedAsset.id,
        data: { deletedAt: new Date().toISOString() },
        trash: true,
      })
      await expect(payload.delete({ collection: 'tags', id: physicalTag.id })).rejects.toThrow(
        'affected assets',
      )
      await expect(
        payload.delete({ collection: 'asset-classes', id: physicalClass.id }),
      ).rejects.toThrow('affected assets')
      await payload.update({
        collection: 'assets',
        id: archivedAsset.id,
        data: { deletedAt: null },
        trash: true,
      })
      expect(
        await payload.findByID({ collection: 'assets', id: archivedAsset.id, depth: 0 }),
      ).toMatchObject({ assetClass: physicalClass.id, manualTags: [physicalTag.id] })
      await payload.delete({ collection: 'assets', id: archivedAsset.id, trash: true })
      const audits = await payload.find({
        collection: 'audit-logs',
        overrideAccess: false,
        user,
        where: {
          and: [
            { targetCollection: { equals: 'virtual-systems' } },
            { documentID: { equals: virtual.id } },
          ],
        },
      })
      expect(audits.totalDocs).toBeGreaterThan(0)
      expect(
        await payload.find({
          collection: 'assets',
          where: { name: { equals: virtual.name } },
        }),
      ).toMatchObject({ totalDocs: 0 })
      const rows = []
      for await (const row of inventoryQualityRows({ payload, user })) rows.push(row)
      expect(rows.map(({ asset: record }) => record.name).sort()).toEqual([
        'Virtual HMI',
        'Visible quality PLC',
      ])
      expect(rows.find(({ asset: record }) => record.id === asset.id)?.statuses).toMatchObject({
        criticality: 'recorded',
        hostname: 'recorded',
        macAddress: 'not-applicable',
      })
      expect(rows.find(({ kind }) => kind === 'virtual')?.statuses).toMatchObject({
        services: 'recorded',
        hostname: 'recorded',
      })
      expect(await inventoryQualitySummary({ payload, user })).toMatchObject({
        assets: 2,
        total: 28,
      })
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id })).customFields,
      ).toMatchObject({ [field.id]: 'existing value' })

      const req = await createLocalReq({ user }, payload)
      req.query = { includeVirtual: 'true' }
      const csv = await (await exportInventoryCSV(req)).text()
      expect(csv).toContain('Active / supported communication protocols')
      expect(csv).toContain("'=EQ-42")
      expect(csv).toContain('Virtual HMI')
      expect(csv).toContain('hmi.example')
      expect(csv).toContain('plc.example')
      expect(csv).not.toContain('existing value')
      expect(csv).toContain('Hypervisor A')
      expect(csv).toContain('eth0: 40')
      expect(csv).not.toContain('Private quality PLC')
      await expect(exportInventoryCSV(await createLocalReq({}, payload))).rejects.toThrow()
      const invalidSearch = await createLocalReq({ user }, payload)
      invalidSearch.query = { includeVirtual: 'true', search: 'plc' }
      await expect(exportInventoryCSV(invalidSearch)).rejects.toThrow(
        'Asset search cannot be combined',
      )
      const duplicate = await payload.create({
        collection: 'asset-fields',
        data: {
          label: `Another existing hostname ${randomUUID()}`,
          type: 'text',
          inventoryEquivalent: 'hostname',
        },
      })
      ids.fields.push(duplicate.id)
      const backupFields = []
      for (const label of ['Backup A', 'Backup B']) {
        const backup = await payload.create({
          collection: 'asset-fields',
          data: {
            label: `${label} ${randomUUID()}`,
            type: 'text',
            inventoryEquivalent: 'backupDetails',
          },
        })
        ids.fields.push(backup.id)
        backupFields.push(backup.id)
      }
      await payload.update({
        collection: 'virtual-systems',
        id: virtual.id,
        data: {
          customFields: {
            [field.id]: 'hmi.example',
            [duplicate.id]: 'other.example',
            [backupFields[0]]: 'Daily',
            [backupFields[1]]: 'Weekly',
          },
        },
        overrideAccess: false,
        user,
      })
      const virtualOnlySite = await payload.create({
        collection: 'sites',
        data: { name: `Virtual only ${randomUUID()}`, type },
      })
      ids.sites.push(virtualOnlySite.id)
      const archived = await payload.create({
        collection: 'virtual-systems',
        data: {
          name: 'Archived virtual system',
          site: virtualOnlySite.id,
          assetClass: virtualClass.id,
          manualTags: [virtualTag.id],
        },
      })
      ids.virtual.push(archived.id)
      await payload.update({
        collection: 'virtual-systems',
        id: virtual.id,
        data: { assetClass: assetClass.id, manualTags: [] },
        overrideAccess: false,
        user,
      })
      await payload.update({
        collection: 'virtual-systems',
        id: archived.id,
        data: { deletedAt: new Date().toISOString() },
        trash: true,
      })
      await expect(payload.delete({ collection: 'sites', id: virtualOnlySite.id })).rejects.toThrow(
        'Trash',
      )
      await expect(payload.delete({ collection: 'tags', id: virtualTag.id })).rejects.toThrow(
        'affected virtual systems',
      )
      await expect(
        payload.delete({ collection: 'asset-classes', id: virtualClass.id }),
      ).rejects.toThrow('affected virtual systems')
      const conflictRows = []
      for await (const row of inventoryQualityRows({ payload, user })) conflictRows.push(row)
      const conflicted = conflictRows.find(({ kind }) => kind === 'virtual')
      expect(conflicted?.statuses.hostname).toBe('conflict')
      expect(conflicted?.conflictingMappings).toEqual(['Hostname', 'Backup frequency / type'])
      expect(await (await exportInventoryCSV(req)).text()).toContain(
        'Hostname; Backup frequency / type',
      )
      await payload.update({
        collection: 'virtual-systems',
        id: virtual.id,
        data: { hostname: 'authoritative.example' },
        overrideAccess: false,
        user,
      })
      const withBuiltIn = []
      for await (const row of inventoryQualityRows({ payload, user })) withBuiltIn.push(row)
      expect(withBuiltIn.find(({ kind }) => kind === 'virtual')).toMatchObject({
        statuses: { hostname: 'recorded' },
        conflictingMappings: ['Hostname', 'Backup frequency / type'],
      })
      expect(await (await exportInventoryCSV(req)).text()).toContain('authoritative.example')
      await payload.update({
        collection: 'virtual-systems',
        id: virtual.id,
        data: {
          hostname: null,
          customFields: { [field.id]: 'hmi.example', [duplicate.id]: 'hmi.example' },
        },
        overrideAccess: false,
        user,
      })
      const mac = `02:${randomBytes(5).toString('hex').match(/../g)!.join(':')}`.toUpperCase()
      const importNmap = async (hostname: string) => {
        const xml = Buffer.from(`
          <nmaprun scanner="nmap" version="7.95" start="${Math.floor(Date.now() / 1000)}"><host>
            <status state="up"/><address addr="192.0.2.88" addrtype="ipv4"/>
            <address addr="${mac}" addrtype="mac" vendor="Adapter maker"/>
            <hostnames><hostname name="${hostname}" type="PTR"/></hostnames>
            <ports><port protocol="tcp" portid="502"><state state="open"/>
              <service name="modbus"/></port></ports>
          </host></nmaprun>
        `)
        const imported = await payload.create({
          collection: 'asset-imports',
          overrideAccess: false,
          user,
          data: { site: site.id, source: 'nmap', status: 'pending', sourceVersion: 'unknown' },
          file: {
            data: xml,
            mimetype: 'application/xml',
            name: `${randomUUID()}.xml`,
            size: xml.length,
          },
        })
        ids.imports.push(imported.id)
        expect(imported.status).toBe('completed')
      }
      await importNmap('reported.example')
      const discovered = (
        await payload.find({
          collection: 'assets',
          depth: 0,
          where: { macAddress: { equals: mac } },
        })
      ).docs[0]
      ids.assets.push(discovered.id)
      expect(discovered).toMatchObject({
        hostname: 'reported.example',
        networkAdapterVendor: 'Adapter maker',
      })
      expect(discovered.vendor).toBeFalsy()
      const bindings = await payload.find({
        collection: 'service-bindings',
        where: { asset: { equals: discovered.id } },
      })
      expect(bindings.docs).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            address: '192.0.2.88',
            port: 502,
            protocol: 'modbus',
            source: 'nmap',
          }),
        ]),
      )
      const endpoints = await payload.find({
        collection: 'network-endpoints',
        depth: 0,
        where: { asset: { equals: discovered.id } },
      })
      await payload.update({
        collection: 'network-endpoints',
        id: endpoints.docs[0].id,
        data: { vlans: [{ idNumber: 40 }] },
        overrideAccess: false,
        user,
      })
      for (const idNumber of [-1, 4096, 1.5]) {
        await expect(
          payload.update({
            collection: 'network-endpoints',
            id: endpoints.docs[0].id,
            data: { vlans: [{ idNumber }] },
            overrideAccess: false,
            user,
          }),
        ).rejects.toThrow()
      }
      await payload.create({
        collection: 'asset-observations',
        data: {
          asset: discovered.id,
          import: ids.imports[0],
          site: site.id,
          source: 'snmp',
          observedAt: '2026-01-01T12:00:00.000Z',
          quality: 'medium',
          fields: {},
          ports: [{ key: 'ifIndex:1', source: 'snmp', portId: 'eth0', vlans: [100] }],
        },
      })
      const observedCSV = await (await exportInventoryCSV(req)).text()
      expect(observedCSV).toContain('eth0 (snmp), observed 2026-01-01T12:00:00.000Z: 100')
      expect(observedCSV).toContain('192.0.2.88 tcp/502 modbus')
      expect(observedCSV).toContain(`${mac}: 40`)
      await payload.update({
        collection: 'assets',
        id: discovered.id,
        data: { hostname: 'human.example' },
        overrideAccess: false,
        user,
      })
      await importNmap('changed.example')
      expect((await payload.findByID({ collection: 'assets', id: discovered.id })).hostname).toBe(
        'human.example',
      )
      await expect(
        payload.create({
          collection: 'virtual-systems',
          overrideAccess: false,
          user,
          data: { name: 'Outside scope', site: other.id },
        }),
      ).rejects.toThrow()
      await expect(payload.delete({ collection: 'sites', id: site.id })).rejects.toThrow()
    } finally {
      for (const id of ids.virtual)
        await payload.delete({ collection: 'virtual-systems', id, trash: true }).catch(() => {})
      for (const id of ids.imports)
        await payload.delete({ collection: 'asset-imports', id }).catch(() => {})
      for (const id of ids.assets)
        await payload.delete({ collection: 'assets', id }).catch(() => {})
      for (const id of ids.fields)
        await payload.delete({ collection: 'asset-fields', id }).catch(() => {})
      for (const id of ids.tags) await payload.delete({ collection: 'tags', id }).catch(() => {})
      for (const id of ids.classes)
        await payload.delete({ collection: 'asset-classes', id }).catch(() => {})
      if (ids.user) await payload.delete({ collection: 'users', id: ids.user }).catch(() => {})
      if (ids.role) await payload.delete({ collection: 'user-roles', id: ids.role }).catch(() => {})
      for (const id of ids.sites) await payload.delete({ collection: 'sites', id }).catch(() => {})
    }
  })
})
