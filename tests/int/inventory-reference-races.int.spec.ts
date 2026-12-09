import { randomUUID } from 'node:crypto'
import { getPayload, type Payload } from 'payload'
import { beforeAll, describe, expect, it } from 'vitest'

import config from '@/payload.config'
import { siteTypeID } from '../siteType'

let payload: Payload

beforeAll(async () => {
  payload = await getPayload({ config })
})

describe('virtual inventory references', () => {
  it('serializes creation and reassignment with deletion of each referenced document', async () => {
    const type = await siteTypeID(payload)
    const baseSite = await payload.create({
      collection: 'sites',
      data: { name: `Reference race ${randomUUID()}`, type },
    })
    try {
      for (const collection of ['sites', 'asset-classes', 'tags'] as const) {
        for (const mode of ['create', 'update'] as const) {
          const target =
            collection === 'sites'
              ? await payload.create({
                  collection,
                  data: { name: `Race site ${randomUUID()}`, type },
                })
              : collection === 'asset-classes'
                ? await payload.create({
                    collection,
                    data: { name: `Race class ${randomUUID()}`, assignmentPriority: 100 },
                  })
                : await payload.create({
                    collection,
                    data: { name: `Race tag ${randomUUID()}`, color: '#555555', manual: true },
                  })
          let virtualID: string | undefined
          try {
            if (mode === 'update')
              virtualID = (
                await payload.create({
                  collection: 'virtual-systems',
                  data: { name: `Race virtual ${randomUUID()}`, site: baseSite.id },
                })
              ).id
            const references = {
              ...(collection === 'sites' ? { site: target.id } : {}),
              ...(collection === 'asset-classes' ? { assetClass: target.id } : {}),
              ...(collection === 'tags' ? { manualTags: [target.id] } : {}),
            }
            const [written, deleted] = await Promise.allSettled([
              virtualID
                ? payload.update({ collection: 'virtual-systems', id: virtualID, data: references })
                : payload.create({
                    collection: 'virtual-systems',
                    data: {
                      name: `Race virtual ${randomUUID()}`,
                      site: baseSite.id,
                      ...references,
                    },
                  }),
              payload.delete({ collection, id: target.id }),
            ])
            if (written.status === 'fulfilled') virtualID = written.value.id
            expect(
              [written.status, deleted.status].filter((status) => status === 'fulfilled'),
            ).toHaveLength(1)
            if (written.status === 'fulfilled') {
              expect(
                await payload.findByID({ collection, id: target.id, disableErrors: true }),
              ).toBeTruthy()
            }
          } finally {
            if (virtualID)
              await payload.delete({ collection: 'virtual-systems', id: virtualID, trash: true })
            await payload.delete({ collection, id: target.id }).catch(() => {})
          }
        }
      }
    } finally {
      await payload.delete({ collection: 'sites', id: baseSite.id }).catch(() => {})
    }
  })

  it('serializes role assignment with role deletion', async () => {
    const baseRole = await payload.create({
      collection: 'user-roles',
      data: { name: `Base role ${randomUUID()}` },
    })
    const target = await payload.create({
      collection: 'user-roles',
      data: { name: `Target role ${randomUUID()}` },
    })
    const user = await payload.create({
      collection: 'users',
      data: {
        email: `race-${randomUUID()}@example.test`,
        password: randomUUID(),
        role: baseRole.id,
      },
    })
    try {
      const [written, deleted] = await Promise.allSettled([
        payload.update({ collection: 'users', id: user.id, data: { role: target.id } }),
        payload.delete({ collection: 'user-roles', id: target.id }),
      ])
      expect(
        [written.status, deleted.status].filter((status) => status === 'fulfilled'),
      ).toHaveLength(1)
      if (written.status === 'fulfilled')
        expect(
          await payload.findByID({
            collection: 'user-roles',
            id: target.id,
            depth: 0,
            disableErrors: true,
          }),
        ).toBeTruthy()
    } finally {
      await payload.delete({ collection: 'users', id: user.id }).catch(() => {})
      await payload.delete({ collection: 'user-roles', id: target.id }).catch(() => {})
      await payload.delete({ collection: 'user-roles', id: baseRole.id }).catch(() => {})
    }
  })
})
