import * as migration_20260922_205151_queued_import_baseline from './20260922_205151_queued_import_baseline'
import * as migration_20260926_111902_site_paths from './20260926_111902_site_paths'
import * as migration_20261010_164200_otter_indexes from './20261010_164200_otter_indexes'
import * as migration_20261013_130000_legacy_identity from './20261013_130000_legacy_identity'
import * as migration_20261018_120000_site_types from './20261018_120000_site_types'
import * as migration_20261019_120000_asset_vulnerability_reviews from './20261019_120000_asset_vulnerability_reviews'
import * as migration_20261106_120000_otter_updates from './20261106_120000_otter_updates'
import * as migration_20261108_120000_asset_tags from './20261108_120000_asset_tags'
import * as migration_20261121_150000_otter_protocol_defaults from './20261121_150000_otter_protocol_defaults'
import * as migration_20261206_120000_vulnerability_applicability from './20261206_120000_vulnerability_applicability'
import * as migration_20261206_180000_potential_vulnerability_count from './20261206_180000_potential_vulnerability_count'
import * as migration_20261206_200000_csaf_all_versions from './20261206_200000_csaf_all_versions'
import * as migration_20261207_120000_pending_vulnerability_review_counts from './20261207_120000_pending_vulnerability_review_counts'
import * as migration_20261210_120000_otter_passive_defaults from './20261210_120000_otter_passive_defaults'
import * as migration_20261211_120000_otter_modbus_defaults from './20261211_120000_otter_modbus_defaults'
import * as migration_20261211_150000_otter_self_report_defaults from './20261211_150000_otter_self_report_defaults'

export const migrations = [
  {
    up: migration_20260922_205151_queued_import_baseline.up,
    down: migration_20260922_205151_queued_import_baseline.down,
    name: '20260922_205151_queued_import_baseline',
  },
  {
    up: migration_20260926_111902_site_paths.up,
    down: migration_20260926_111902_site_paths.down,
    name: '20260926_111902_site_paths',
  },
  {
    up: migration_20261010_164200_otter_indexes.up,
    down: migration_20261010_164200_otter_indexes.down,
    name: '20261010_164200_otter_indexes',
  },
  {
    up: migration_20261013_130000_legacy_identity.up,
    down: migration_20261013_130000_legacy_identity.down,
    name: '20261013_130000_legacy_identity',
  },
  {
    up: migration_20261018_120000_site_types.up,
    down: migration_20261018_120000_site_types.down,
    name: '20261018_120000_site_types',
  },
  {
    up: migration_20261019_120000_asset_vulnerability_reviews.up,
    down: migration_20261019_120000_asset_vulnerability_reviews.down,
    name: '20261019_120000_asset_vulnerability_reviews',
  },
  {
    up: migration_20261106_120000_otter_updates.up,
    down: migration_20261106_120000_otter_updates.down,
    name: '20261106_120000_otter_updates',
  },
  {
    up: migration_20261108_120000_asset_tags.up,
    down: migration_20261108_120000_asset_tags.down,
    name: '20261108_120000_asset_tags',
  },
  {
    up: migration_20261121_150000_otter_protocol_defaults.up,
    down: migration_20261121_150000_otter_protocol_defaults.down,
    name: '20261121_150000_otter_protocol_defaults',
  },
  {
    up: migration_20261206_120000_vulnerability_applicability.up,
    down: migration_20261206_120000_vulnerability_applicability.down,
    name: '20261206_120000_vulnerability_applicability',
  },
  {
    up: migration_20261206_180000_potential_vulnerability_count.up,
    down: migration_20261206_180000_potential_vulnerability_count.down,
    name: '20261206_180000_potential_vulnerability_count',
  },
  {
    up: migration_20261206_200000_csaf_all_versions.up,
    down: migration_20261206_200000_csaf_all_versions.down,
    name: '20261206_200000_csaf_all_versions',
  },
  {
    up: migration_20261207_120000_pending_vulnerability_review_counts.up,
    down: migration_20261207_120000_pending_vulnerability_review_counts.down,
    name: '20261207_120000_pending_vulnerability_review_counts',
  },
  {
    up: migration_20261210_120000_otter_passive_defaults.up,
    down: migration_20261210_120000_otter_passive_defaults.down,
    name: '20261210_120000_otter_passive_defaults',
  },
  {
    up: migration_20261211_120000_otter_modbus_defaults.up,
    down: migration_20261211_120000_otter_modbus_defaults.down,
    name: '20261211_120000_otter_modbus_defaults',
  },
  {
    up: migration_20261211_150000_otter_self_report_defaults.up,
    down: migration_20261211_150000_otter_self_report_defaults.down,
    name: '20261211_150000_otter_self_report_defaults',
  },
]
