import { randomBytes, randomUUID } from 'node:crypto'
import { getPayload, type Payload } from 'payload'
import { beforeAll, describe, expect, it } from 'vitest'

import config from '@/payload.config'
import { ensureAssetClass } from '@/collections/AssetClasses'
import { ensureAdminRole } from '@/collections/UserRoles'
import { siteTypeID } from '../siteType'

let payload: Payload

beforeAll(async () => {
  payload = await getPayload({ config })
})

describe('Nmap observation evidence', () => {
  it('preserves unbound services and keeps repeated hosts in observation-time order', async () => {
    const role = await ensureAdminRole(payload)
    const user = await payload.create({
      collection: 'users',
      data: { email: `${randomUUID()}@example.test`, password: randomUUID(), role: role.id },
    })
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Nmap evidence ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    const imports: string[] = []
    const assets: string[] = []
    const mac = () => `02:${randomBytes(5).toString('hex').match(/../g)!.join(':')}`.toUpperCase()
    const humanMAC = mac()
    const firstMAC = mac()
    const secondMAC = mac()
    const host = (address: string, hardware: string, time?: number, port?: number) =>
      `<host${time ? ` endtime="${time}"` : ''}><status state="up"/>
        <address addr="${address}" addrtype="ipv4"/><address addr="${hardware}" addrtype="mac"/>
        ${port ? `<ports><port protocol="tcp" portid="${port}"><state state="open"/><service name="test"/></port></ports>` : ''}
      </host>`
    const upload = async (
      hosts: string,
      scanStart: number | null = Math.floor(Date.now() / 1000),
    ) => {
      const data = Buffer.from(
        `<nmaprun scanner="nmap" version="7.95"${scanStart === null ? '' : ` start="${scanStart}"`}>${hosts}</nmaprun>`,
      )
      const imported = await payload.create({
        collection: 'asset-imports',
        overrideAccess: false,
        user,
        data: { site: site.id, source: 'nmap', sourceVersion: 'unknown', status: 'pending' },
        file: { data, mimetype: 'application/xml', name: `${randomUUID()}.xml`, size: data.length },
      })
      imports.push(imported.id)
      expect(imported.status).toBe('completed')
      return imported
    }
    try {
      const human = await payload.create({
        collection: 'assets',
        overrideAccess: false,
        user,
        data: {
          name: 'Human-addressed device',
          site: site.id,
          assetClass: (await ensureAssetClass(payload, 'other')).id,
          ipAddress: '192.0.2.10',
          macAddress: humanMAC,
          status: 'unknown',
        },
      })
      assets.push(human.id)
      const conflict = await upload(host('192.0.2.11', humanMAC, undefined, 502))
      expect(conflict.warnings).toContain('retained as evidence')
      expect((await payload.findByID({ collection: 'assets', id: human.id })).ipAddress).toBe(
        '192.0.2.10',
      )
      expect(
        (
          await payload.find({
            collection: 'service-bindings',
            where: { asset: { equals: human.id } },
          })
        ).totalDocs,
      ).toBe(0)
      const observations = await payload.find({
        collection: 'asset-observations',
        where: { asset: { equals: human.id } },
      })
      expect(observations.docs).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            source: 'nmap',
            fields: expect.objectContaining({
              services: expect.arrayContaining([
                expect.objectContaining({ address: '192.0.2.11', port: 502 }),
              ]),
            }),
          }),
        ]),
      )

      const middle = 1735732800
      await upload(host('192.0.2.20', firstMAC, middle) + host('192.0.2.21', secondMAC, middle))
      const devices = await payload.find({
        collection: 'assets',
        depth: 0,
        where: { macAddress: { in: [firstMAC, secondMAC] } },
      })
      assets.push(...devices.docs.map(({ id }) => id))
      expect(devices.docs).toHaveLength(2)
      const repeated = await upload(
        host('192.0.2.20', firstMAC, middle - 3600, 1111) +
          host('192.0.2.20', firstMAC, middle + 3600, 2222) +
          host('192.0.2.21', secondMAC, middle + 3600, 2222) +
          host('192.0.2.21', secondMAC, middle - 3600, 1111),
      )
      expect(repeated).toMatchObject({ createdAssets: 0, updatedAssets: 2 })
      for (const device of devices.docs) {
        const bindings = await payload.find({
          collection: 'service-bindings',
          where: { asset: { equals: device.id } },
        })
        expect(bindings.docs.map(({ port }) => port)).toEqual([2222])
        const history = await payload.find({
          collection: 'asset-observations',
          where: { asset: { equals: device.id } },
        })
        expect(history.docs.map(({ observedAt }) => observedAt).sort()).toEqual([
          new Date((middle - 3600) * 1000).toISOString(),
          new Date(middle * 1000).toISOString(),
          new Date((middle + 3600) * 1000).toISOString(),
        ])
      }
      const first = devices.docs.find(({ macAddress }) => macAddress === firstMAC)!
      const endpoint = (
        await payload.find({
          collection: 'network-endpoints',
          where: { asset: { equals: first.id } },
        })
      ).docs[0]!
      await payload.update({
        collection: 'network-endpoints',
        id: endpoint.id,
        user,
        data: { lastSeen: new Date((middle + 10800) * 1000).toISOString() },
      })
      await upload(host('192.0.2.20', firstMAC, middle + 7200, 3333))
      expect(
        (
          await payload.find({
            collection: 'service-bindings',
            where: { and: [{ asset: { equals: first.id } }, { port: { equals: 3333 } }] },
          })
        ).docs,
      ).toHaveLength(0)
      const oldScan = await upload(host('192.0.2.98', firstMAC, undefined, 9998), middle - 7200)
      expect(oldScan.warnings).toContain('retained as evidence')
      const unknownTime = await upload(host('192.0.2.99', firstMAC, undefined, 9999), null)
      expect(unknownTime.updatedAssets).toBe(0)
      expect(unknownTime.warnings).toContain('missing scan time')
      expect(unknownTime.unresolved).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            observations: expect.arrayContaining([
              expect.objectContaining({
                fields: expect.objectContaining({
                  services: expect.arrayContaining([expect.objectContaining({ port: 9999 })]),
                }),
              }),
            ]),
          }),
        ]),
      )
      expect((await payload.findByID({ collection: 'assets', id: first.id })).ipAddress).toBe(
        '192.0.2.20',
      )
      const noIPMAC = mac()
      const noIP = await upload(
        `<host><status state="up"/><address addr="${noIPMAC}" addrtype="mac"/>
          <ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host>`,
      )
      expect(noIP.warnings).toContain('retained as evidence')
      const noIPAsset = (
        await payload.find({ collection: 'assets', where: { macAddress: { equals: noIPMAC } } })
      ).docs[0]
      assets.push(noIPAsset.id)
      const noIPObservations = await payload.find({
        collection: 'asset-observations',
        where: { asset: { equals: noIPAsset.id } },
      })
      expect(noIPObservations.docs).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            fields: expect.objectContaining({
              services: expect.arrayContaining([expect.objectContaining({ port: 443 })]),
            }),
          }),
        ]),
      )
    } finally {
      for (const id of imports)
        await payload.delete({ collection: 'asset-imports', id }).catch(() => {})
      for (const id of assets)
        await payload.delete({ collection: 'assets', id, trash: true }).catch(() => {})
      await payload.delete({ collection: 'sites', id: site.id }).catch(() => {})
      await payload.delete({ collection: 'users', id: user.id }).catch(() => {})
    }
  })
})
