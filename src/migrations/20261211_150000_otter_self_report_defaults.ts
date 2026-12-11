import type { MigrateUpArgs } from '@payloadcms/db-mongodb'

import { writeMigrationAudit } from './20261013_130000_legacy_identity'

// Pre-existing Otter configurations predate host self-reporting and must keep
// it explicitly disabled: absent selfReport becomes false.
export async function up(args: MigrateUpArgs): Promise<void> {
  const { payload, session } = args
  const profiles = payload.db.collections['otter-profiles'].collection
  const missing = { 'configuration.selfReport': null }

  for await (const profile of profiles.find(
    { configuration: { $type: 'object' }, ...missing },
    {
      projection: { name: 1, site: 1, 'configuration.selfReport': 1 },
      session,
    },
  )) {
    const before = { selfReport: profile.configuration?.selfReport }
    const after = { selfReport: false }
    await profiles.updateOne(
      { _id: profile._id },
      { $set: { 'configuration.selfReport': false } },
      { session },
    )
    const subject = { id: String(profile._id), name: profile.name }
    await writeMigrationAudit(args, {
      before: { ...subject, configuration: before },
      after: { ...subject, configuration: after },
      siteID: profile.site ? String(profile.site) : undefined,
      targetCollection: 'otter-profiles',
    })
  }
}

export async function down(): Promise<void> {
  throw new Error('Otter self-report defaults are not reversible; restore a database backup.')
}
