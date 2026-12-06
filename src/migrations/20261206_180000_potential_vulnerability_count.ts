import type { MigrateDownArgs, MigrateUpArgs } from '@payloadcms/db-mongodb'
import { recountAssetVulnerabilities } from '../vulnerabilities/match'

export async function up({ payload }: MigrateUpArgs): Promise<void> {
  await recountAssetVulnerabilities(payload)
}

export async function down({ payload }: MigrateDownArgs): Promise<void> {
  await recountAssetVulnerabilities(payload)
}
