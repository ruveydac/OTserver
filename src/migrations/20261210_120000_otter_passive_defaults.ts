import type { MigrateUpArgs } from '@payloadcms/db-mongodb'

import { writeMigrationAudit } from './20261013_130000_legacy_identity'

// Pre-existing Otter configurations predate passive discovery and must not
// silently capture it: absent passiveEnabled becomes an explicit false.
export async function up(args: MigrateUpArgs): Promise<void> {
  const { payload, session } = args
  const profiles = payload.db.collections['otter-profiles'].collection

  for await (const profile of profiles.find(
    { configuration: { $type: 'object' }, 'configuration.passiveEnabled': null },
    {
      projection: {
        name: 1,
        site: 1,
        'configuration.passiveEnabled': 1,
        'configuration.reportMinutes': 1,
      },
      session,
    },
  )) {
    const before = {
      passiveEnabled: profile.configuration?.passiveEnabled,
    }
    await profiles.updateOne(
      { _id: profile._id },
      { $set: { 'configuration.passiveEnabled': false } },
      { session },
    )
    const subject = { id: String(profile._id), name: profile.name }
    await writeMigrationAudit(args, {
      before: { ...subject, configuration: before },
      after: { ...subject, configuration: { passiveEnabled: false } },
      siteID: profile.site ? String(profile.site) : undefined,
      targetCollection: 'otter-profiles',
    })
  }
}

export async function down(): Promise<void> {
  throw new Error('Otter passive defaults are not reversible; restore a database backup.')
}
