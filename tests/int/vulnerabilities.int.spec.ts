import config from '@/payload.config'
import { siteTypeID } from '../siteType'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { gzipSync } from 'node:zlib'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { createLocalReq, getPayload, type Payload, type TypedUser } from 'payload'

import { ensureAssetClass } from '../../src/collections/AssetClasses'
import { Assets } from '../../src/collections/Assets'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import { MAX_CUSTOM_CSAF_FEEDS } from '../../src/vulnerabilities/sources'
vi.mock('../../src/components/AssetVulnerabilityReviewActions', () => ({ default: () => null }))
import AssetVulnerabilitiesView from '../../src/components/AssetVulnerabilitiesView'
import {
  loadAssetVulnerabilityReviews,
  performVulnerabilityReview,
  vulnerabilityReviewAction,
} from '../../src/vulnerabilities/reviews'
import { performIdentityAction } from '../../src/identity/actions'
import {
  CISA_CSAF_FEED_URLS,
  affectedProducts,
  CISA_KEV_URL,
  CSAF_AGGREGATOR_URL,
  ISIDATEN_CSAF_AGGREGATOR_URL,
  csafDirectoryFileURL,
  downloadFeed,
  feedText,
  feedUnavailable,
  MISSING_OFFLINE_FILE,
  readFeed,
  searchKeys,
  FIRST_NVD_YEAR,
  ICS_ADVISORY_URL,
  initializeVulnerabilityFeeds,
  executeScheduledVulnerabilityFeedSync,
  NVD_FEED_BASE_URL,
  isPublicFeedAddress,
  validateCsafFeedURL,
  validateCustomCsafFeeds,
  parseCisaCatalog,
  parseCpe,
  parseCsafAggregator,
  parseCsafDirectoryIndex,
  parseCsafDirectoryMetadata,
  parseCsafDocument,
  parseCsafProviderMetadata,
  parseCsv,
  parseIcsAdvisories,
  parseNvdFeed,
  parseNvdMeta,
  parseRolieFeed,
  mergeCsafDocuments,
  loadCsafSnapshot,
  MAX_CSAF_DIRECTORY_FEEDS,
  MAX_CSAF_DOCUMENTS,
  MAX_CSAF_UNAVAILABLE,
  syncVulnerabilityFeeds,
  upsertVulnerabilities,
} from '../../src/vulnerabilities/feeds'
import {
  assetFingerprint,
  assignVulnerabilityCount,
  bySeverity,
  catalogIsLoaded,
  compareVersions,
  countAssetVulnerabilities,
  describeConstraint,
  findAssetVulnerabilities,
  findPotentialAssetVulnerabilities,
  matchAssetVulnerabilities,
  normalizeKey,
  productSearchKey,
  recountAssetVulnerabilities,
  satisfiesConstraint,
  searchTokens,
  similarity,
  versionEvidence,
  vulnerabilityCandidateQuery,
} from '../../src/vulnerabilities/match'
import { migrations } from '../../src/migrations'

const fixture = async (name: string) =>
  JSON.parse(
    await readFile(new URL(`../vulnerability_files/${name}`, import.meta.url), 'utf8'),
  ) as unknown

const textFixture = (name: string) =>
  readFile(new URL(`../vulnerability_files/${name}`, import.meta.url), 'utf8')

const nvdFeed = () => fixture('nvdcve-2.0-2024.json')
const kevCatalog = () => fixture('known_exploited_vulnerabilities.json')
const csafAggregator = () => fixture('csaf-aggregator.json')
const csafProviderMetadata = () => fixture('csaf-provider-metadata.json')
const csafRolie = () => fixture('csaf-rolie.json')
const csafDocument = () => fixture('csaf-document.json')
const icsCsv = () => textFixture('ics-advisory-project.csv')
const emptyCsafAggregator = () => ({ aggregator_version: '2.0', csaf_providers: [] })

const feedDocument = {
  firmwareVersion: 'V2.5',
  hardwareVersion: '1.0',
  model: 'SIMATIC S7-1500 CPU 1516-3 PN/DP',
  operatingSystem: '',
  vendor: 'Siemens AG',
}

describe('vocabulary normalization', () => {
  it('normalizes vendors, products, and tokens', () => {
    expect(normalizeKey('Siemens AG')).toBe('siemensag')
    expect(normalizeKey('SIMATIC S7-1500')).toBe('simatics71500')
    expect(productSearchKey('simatic_s7-1500_firmware')).toBe('simatics71500')
    expect(productSearchKey('simatic_s7-1500')).toBe('simatics71500')
    expect(searchTokens('Siemens AG, SIMATIC S7-1500 Firmware Series')).toEqual([
      'siemens',
      'simatic',
      's7',
      '1500',
    ])
    expect(searchTokens('')).toEqual([])
  })

  it('scores fuzzy text similarity', () => {
    expect(similarity('siemens', 'siemens')).toBe(1)
    expect(similarity('siemensag', 'siemens')).toBeGreaterThan(0.8)
    expect(similarity('siemens', 'rockwell')).toBeLessThan(0.3)
    expect(similarity('', 'siemens')).toBe(0)
    expect(similarity('a', 'b')).toBe(0)
    expect(assetFingerprint(feedDocument)).toBe(
      assetFingerprint({ ...feedDocument, vendor: ' Siemens AG ', operatingSystem: null }),
    )
  })
})

describe('version evaluation', () => {
  it('compares version segments numerically and alphabetically', () => {
    expect(compareVersions('1.2.10', '1.2.9')).toBe(1)
    expect(compareVersions('V2.5', '2.5')).toBe(0)
    expect(compareVersions('2.5', '2.5.0')).toBe(0)
    expect(compareVersions('2.9', '3.0')).toBe(-1)
    expect(compareVersions('1.0a', '1.0b')).toBe(-1)
    expect(compareVersions('1.0b', '1.0a')).toBe(1)
    expect(compareVersions('1.0a', '1.0a')).toBe(0)
    expect(compareVersions('', '')).toBe(0)
  })

  it('applies CPE version constraints and describes them', () => {
    const range = {
      part: 'a',
      product: 'simatic_s7-1500_firmware',
      vendor: 'siemens',
      version: '*',
      versionEndExcluding: '2.9',
      versionStartIncluding: '1.0',
    }
    expect(satisfiesConstraint('2.5', range)).toBe(true)
    expect(satisfiesConstraint('2.9', range)).toBe(false)
    expect(satisfiesConstraint('0.9', range)).toBe(false)
    expect(describeConstraint(range)).toBe('>= 1.0, < 2.9')

    expect(satisfiesConstraint('2.5', { ...range, version: '2.5' })).toBe(true)
    expect(satisfiesConstraint('3.0', { ...range, version: '3.0' })).toBe(false)
    expect(satisfiesConstraint('2.5', { ...range, version: '3.0' })).toBe(false)
    expect(
      satisfiesConstraint('2.9', {
        part: 'a',
        product: 'p',
        vendor: 'v',
        version: '*',
        versionEndIncluding: '2.9',
        versionStartExcluding: '1.0',
      }),
    ).toBe(true)
    expect(describeConstraint({ part: 'a', product: 'p', vendor: 'v', version: '*' })).toBe(
      'all versions',
    )
    // A CPE without version information can never be confirmed.
    expect(satisfiesConstraint('2.5', { part: 'a', product: 'p', vendor: 'v', version: '-' })).toBe(
      false,
    )
    expect(
      satisfiesConstraint('1.0', { part: 'a', product: 'p', vendor: 'v', version: '1.0' }),
    ).toBe(true)
  })

  it('routes CPE parts to the matching asset version fields', () => {
    expect(versionEvidence(feedDocument, 'a')).toEqual([
      { source: 'firmware version', version: 'V2.5' },
    ])
    expect(versionEvidence({ model: 'SIMATIC S7-1500 V2.5' }, 'a')).toEqual([
      { source: 'model', version: 'V2.5' },
    ])
    expect(versionEvidence(feedDocument, 'h')).toEqual([
      { source: 'hardware version', version: '1.0' },
    ])
    expect(
      versionEvidence({ operatingSystem: 'Windows 10 Pro 1607', vendor: 'Microsoft' }, 'o'),
    ).toEqual([{ source: 'operating system', version: '1607' }])
    expect(versionEvidence({ operatingSystem: 'Ubuntu 22.04 LTS' }, 'o')).toEqual([
      { source: 'operating system', version: '22.04' },
    ])
    expect(versionEvidence({ firmwareVersion: 'V2.8.0' }, 'o')).toEqual([])
    expect(versionEvidence({ vendor: 'Siemens' }, 'a')).toEqual([])
    expect(versionEvidence({}, 'h')).toEqual([])
    expect(versionEvidence({}, 'o')).toEqual([])
  })
})

describe('feed parsing', () => {
  it('parses CPE strings defensively', () => {
    expect(parseCpe('cpe:2.3:a:siemens:simatic_s7-1500_firmware:*:*:*:*:*:*:*:*')).toEqual({
      part: 'a',
      product: 'simatic_s7-1500_firmware',
      vendor: 'siemens',
      version: '*',
    })
    expect(parseCpe('cpe:2.3:o:microsoft:windows_10:1607:*:*:*:*:*:*:*')).toMatchObject({
      part: 'o',
      version: '1607',
    })
    expect(parseCpe('cpe:2.3:a:vendor:product\\:with\\:colons:1.0:*:*:*:*:*:*:*')).toMatchObject({
      product: 'product:with:colons',
    })
    expect(parseCpe('cpe:2.3:a:vendor:product:1.0:update:*:*:*:*:*:*')).toMatchObject({
      conditional: true,
    })
    expect(parseCpe('cpe:2.3:o:siemens:6gk5216-0ba00-2aa3_firmware:*:*:*:*:*:*:*:*')).toMatchObject(
      {
        orderNumber: '6GK5 216-0BA00-2AA3',
      },
    )
    expect(
      matchAssetVulnerabilities({ vendor: 'Vendor', model: 'Product', firmwareVersion: '1.0' }, [
        {
          cve: 'CVE-2099-0344',
          status: 'Analyzed',
          affected: affectedProducts([
            {
              nodes: [
                {
                  operator: 'OR',
                  cpeMatch: [
                    {
                      vulnerable: true,
                      criteria: 'cpe:2.3:a:vendor:product:1.0:update:*:*:*:*:*:*',
                    },
                  ],
                },
              ],
            },
          ]),
        },
      ]),
    ).toMatchObject([{ confidence: 'potential' }])
    expect(parseCpe('cpe:2.3:x:vendor:product:1.0:*:*:*:*:*:*:*')).toBeUndefined()
    expect(parseCpe('cpe:2.3:a:vendor:product:1.0')).toBeUndefined()
    expect(parseCpe('cpe:2.3:a:*:product:1.0:*:*:*:*:*:*:*')).toBeUndefined()
    expect(parseCpe('cpe:2.3:a:vendor:*:1.0:*:*:*:*:*:*:*')).toBeUndefined()
    expect(parseCpe('cpe:/a:legacy')).toBeUndefined()
    expect(parseCpe(42)).toBeUndefined()
    expect(parseCpe('cpe:2.3:a')).toBeUndefined()
  })

  it('reads the published NVD feed metadata', () => {
    expect(
      parseNvdMeta(
        'lastModifiedDate:2026-09-10T03:00:00-04:00\nsize:247350327\nzipSize:20165415\ngzSize:20165279\nsha256:A2695F3AE4C4F6F89125C8C135176CA997642248C4F1FA6BD590D03BC7D80435\n',
      ),
    ).toEqual({
      sha256: 'a2695f3ae4c4f6f89125c8c135176ca997642248c4f1fa6bd590d03bc7d80435',
    })
    expect(parseNvdMeta('garbage')).toEqual({})
  })

  it('flattens configurations into affected products', async () => {
    const documents = parseNvdFeed(await nvdFeed())
    expect(documents.map(({ cve }) => cve)).toEqual([
      'CVE-2099-0001',
      'CVE-2099-0002',
      'CVE-2099-0003',
      'CVE-2099-0004',
      'CVE-2099-0005',
      'CVE-2099-0006',
      'CVE-2099-0007',
    ])

    const [first] = documents
    expect(first.set).toMatchObject({
      cvssScore: 9.8,
      cvssSeverity: 'CRITICAL',
      references: ['https://cert-portal.example.test/advisory/CVE-2099-0001'],
      status: 'Analyzed',
    })
    expect(first.set.description).toContain('A stack-based buffer overflow')
    // Negated nodes and non-vulnerable matches never become evidence.
    expect(first.set.affected).toEqual([
      {
        cpe: 'cpe:2.3:a:siemens:simatic_s7-1500_firmware:*:*:*:*:*:*:*:*',
        part: 'a',
        product: 'simatic_s7-1500_firmware',
        simple: true,
        vendor: 'siemens',
        version: '*',
        versionEndExcluding: '2.9',
        versionStartIncluding: '1.0',
      },
    ])
    expect(first.set.products).toEqual(['simatics71500'])
    expect(first.set.productTokens).toEqual(['simatic', 's7', '1500'])

    expect(documents[1].set).toMatchObject({ cvssScore: 7.5, cvssSeverity: 'HIGH' })
    expect(documents[3].set.affected).toEqual([])
    expect(documents[4].set).toMatchObject({ affected: [], status: 'Rejected' })
    expect(documents[6].set.affected).toEqual([
      {
        cpe: 'cpe:2.3:o:microsoft:windows_10:1607:*:*:*:*:*:*:*',
        part: 'o',
        product: 'windows_10',
        simple: true,
        vendor: 'microsoft',
        version: '1607',
      },
    ])
  })

  it('skips malformed and empty feed input', () => {
    expect(() => parseNvdFeed(undefined)).toThrow('vulnerabilities array')
    expect(() => parseNvdFeed({ vulnerabilities: 'nope' })).toThrow('vulnerabilities array')
    expect(parseNvdFeed({ vulnerabilities: [{ cve: { id: 'nope' } }, { cve: {} }, null] })).toEqual(
      [],
    )
    expect(
      parseNvdFeed({
        vulnerabilities: [
          {
            cve: {
              configurations: 'junk',
              descriptions: [],
              id: 'CVE-2099-0009',
              metrics: { cvssMetricV31: [{ cvssData: { baseScore: 'NaN' } }] },
            },
          },
        ],
      })[0].set,
    ).toMatchObject({ affected: [], description: '', products: [], references: [] })
    expect(affectedProducts(undefined)).toEqual([])
  })

  it('does not count a CPE that requires another platform or a negated condition', () => {
    const [entry] = affectedProducts([
      {
        operator: 'AND',
        nodes: [
          {
            cpeMatch: [
              {
                vulnerable: true,
                criteria: 'cpe:2.3:o:siemens:s7-1500_cpu_firmware:*:*:*:*:*:*:*:*',
              },
            ],
          },
          {
            cpeMatch: [
              { vulnerable: false, criteria: 'cpe:2.3:h:siemens:platform:1:*:*:*:*:*:*:*' },
            ],
          },
        ],
      },
    ])
    expect(entry).toMatchObject({ conditional: true })
    expect(
      matchAssetVulnerabilities(
        {
          vendor: 'Siemens',
          model: 'S7-1500 CPU',
          firmwareVersion: 'V2.8.0',
        },
        [{ cve: 'CVE-2099-0998', status: 'Analyzed', affected: [entry] }],
      ),
    ).toMatchObject([{ confidence: 'potential', reason: expect.stringContaining('conditions') }])
  })

  it('keeps an independent NVD OR alternative supported when a sibling has conditions', () => {
    const [entry] = affectedProducts([
      {
        nodes: [
          {
            operator: 'OR',
            cpeMatch: [
              {
                vulnerable: true,
                criteria: 'cpe:2.3:o:siemens:s7-1500_cpu_firmware:*:*:*:*:*:*:*:*',
                versionEndExcluding: '2.9',
              },
            ],
            children: [
              {
                operator: 'AND',
                cpeMatch: [
                  {
                    vulnerable: true,
                    criteria: 'cpe:2.3:o:siemens:another_firmware:*:*:*:*:*:*:*:*',
                  },
                ],
              },
            ],
          },
        ],
      },
    ])
    expect(entry).toMatchObject({ simple: true })
    expect(
      matchAssetVulnerabilities(
        { vendor: 'Siemens', model: 'S7-1500 CPU', firmwareVersion: 'V2.8.0' },
        [{ cve: 'CVE-2099-0998', status: 'Analyzed', affected: [entry] }],
      ),
    ).toMatchObject([{ confidence: 'supported' }])
  })

  it('does not support NVD configurations with an unknown node operator', () => {
    const [entry] = affectedProducts([
      {
        nodes: [
          {
            operator: 'XOR',
            cpeMatch: [
              {
                vulnerable: true,
                criteria: 'cpe:2.3:o:siemens:s7-1500_cpu_firmware:*:*:*:*:*:*:*:*',
              },
            ],
          },
        ],
      },
    ])
    expect(entry.conditional).toBe(true)
    expect(
      matchAssetVulnerabilities(
        { vendor: 'Siemens', model: 'S7-1500 CPU', firmwareVersion: 'V2.8.0' },
        [{ cve: 'CVE-2099-0998', status: 'Analyzed', affected: [entry] }],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
    expect(
      affectedProducts([
        {
          operator: 'XOR',
          nodes: [
            {
              operator: 'OR',
              cpeMatch: [
                {
                  vulnerable: true,
                  criteria: 'cpe:2.3:o:siemens:s7-1500_cpu_firmware:*:*:*:*:*:*:*:*',
                },
              ],
            },
          ],
        },
      ])[0],
    ).toMatchObject({ conditional: true })
  })

  it('keeps old NVD entries without a status outside the automatic count', () => {
    const affected = [
      {
        cpe: 'cpe:2.3:o:siemens:s7-1500_cpu_firmware:*:*:*:*:*:*:*:*',
        part: 'o',
        vendor: 'siemens',
        product: 's7-1500_cpu_firmware',
        version: '*',
      },
    ]
    expect(
      matchAssetVulnerabilities(
        {
          vendor: 'Siemens',
          model: 'S7-1500 CPU',
          firmwareVersion: 'V2.8.0',
        },
        [{ cve: 'CVE-2099-0998', affected }],
      ),
    ).toMatchObject([{ confidence: 'potential', reason: expect.stringContaining('Reimport') }])
  })

  it('marks all NVD entries uncertain if a configuration is too deep to inspect', () => {
    let node: Record<string, unknown> = {
      cpeMatch: [
        { vulnerable: true, criteria: 'cpe:2.3:o:siemens:hidden_firmware:*:*:*:*:*:*:*:*' },
      ],
    }
    for (let depth = 0; depth < 18; depth += 1) node = { children: [node] }
    const affected = affectedProducts([
      {
        nodes: [
          {
            cpeMatch: [
              {
                vulnerable: true,
                criteria: 'cpe:2.3:o:siemens:s7-1500_cpu_firmware:*:*:*:*:*:*:*:*',
              },
            ],
          },
          node,
        ],
      },
    ])
    expect(affected).toMatchObject([{ conditional: true }])
    expect(
      matchAssetVulnerabilities(
        {
          vendor: 'Siemens',
          model: 'S7-1500 CPU',
          firmwareVersion: 'V2.8.0',
        },
        [{ cve: 'CVE-2099-0998', status: 'Analyzed', affected }],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
  })

  it('keeps a published Siemens order number and range on CSAF products', () => {
    const [document] = parseCsafDocument({
      document: { csaf_version: '2.0', tracking: {} },
      product_tree: {
        branches: [
          {
            category: 'vendor',
            name: 'Siemens',
            branches: [
              {
                category: 'product_name',
                name: 'SCALANCE SC636-2C (6GK5 636-2GS00-2AC2)',
                branches: [
                  {
                    category: 'product_version_range',
                    name: '< V2.1.4',
                    product: { product_id: 'P1' },
                  },
                ],
              },
            ],
          },
        ],
        full_product_names: [
          {
            product_id: 'P1',
            product_identification_helper: {
              cpe: 'cpe:2.3:o:siemens:scalance_sc636-2c_firmware:9.9:*:*:*:*:*:*:*',
            },
          },
        ],
      },
      vulnerabilities: [{ cve: 'CVE-2099-0996', product_status: { known_affected: ['P1'] } }],
    })
    expect(document.set.affected).toMatchObject([
      {
        orderNumber: '6GK5 636-2GS00-2AC2',
        product: 'SCALANCE SC636-2C',
        version: '*',
        versionEndExcluding: '2.1.4',
      },
    ])
    expect(document.set.products).toContain('6gk56362gs002ac2')
  })

  it('matches only explicitly affected CSAF product statuses', () => {
    const documents = parseCsafDocument({
      document: { csaf_version: '2.0' },
      product_tree: {
        branches: [
          {
            category: 'vendor',
            name: 'Rockwell Automation',
            branches: [
              {
                category: 'product_name',
                name: '1756-ENBT module',
                branches: ['1.0', '2.0', '3.0', '4.0', '5.0', '6.0'].map((version) => ({
                  category: 'product_version',
                  name: version,
                  product: { product_id: `P${version[0]}` },
                })),
              },
            ],
          },
        ],
      },
      vulnerabilities: [
        {
          cve: 'CVE-2099-0344',
          product_status: {
            first_affected: ['P1'],
            known_affected: ['P2'],
            last_affected: ['P3'],
            fixed: ['P4'],
            known_not_affected: ['P5'],
            under_investigation: ['P6'],
          },
        },
      ],
    })
    expect(documents[0].set.affected).toMatchObject([
      { version: '2.0' },
      { version: '1.0' },
      { version: '3.0' },
      { version: '6.0', conditional: true },
    ])
    expect(documents[0].set.csafNotAffected).toMatchObject([{ version: '4.0' }, { version: '5.0' }])
    for (const version of ['1.0', '2.0', '3.0'])
      expect(
        matchAssetVulnerabilities(
          { vendor: 'Rockwell Automation', model: '1756-ENBT module', firmwareVersion: version },
          [{ cve: documents[0].cve, status: 'CSAF', affected: documents[0].set.affected as never }],
        ),
      ).toMatchObject([{ confidence: 'supported' }])
    for (const version of ['4.0', '5.0'])
      expect(
        matchAssetVulnerabilities(
          { vendor: 'Rockwell Automation', model: '1756-ENBT module', firmwareVersion: version },
          [{ cve: documents[0].cve, status: 'CSAF', affected: documents[0].set.affected as never }],
        ),
      ).toEqual([])
    expect(
      matchAssetVulnerabilities(
        { vendor: 'Rockwell Automation', model: '1756-ENBT module', firmwareVersion: '6.0' },
        [{ cve: documents[0].cve, status: 'CSAF', affected: documents[0].set.affected as never }],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
  })

  it('keeps CSAF installed-product relationships uncertain without both component identities', () => {
    const [document] = parseCsafDocument({
      document: { csaf_version: '2.0' },
      product_tree: {
        branches: [
          {
            category: 'vendor',
            name: 'Rockwell Automation',
            branches: [
              {
                category: 'product_name',
                name: '1756-ENBT module',
                product: { product_id: 'P1' },
              },
              {
                category: 'product_name',
                name: 'Controller Tool',
                product: { product_id: 'P2' },
              },
            ],
          },
        ],
        relationships: [
          {
            category: 'installed_on',
            product_reference: 'P1',
            relates_to_product_reference: 'P2',
            full_product_name: { product_id: 'R1', name: 'Controller Tool on module' },
          },
        ],
      },
      vulnerabilities: [{ cve: 'CVE-2099-0344', product_status: { known_affected: ['R1'] } }],
    })
    expect(document.set.affected).toMatchObject([
      { product: '1756-ENBT module', conditional: true },
      { product: 'Controller Tool', conditional: true },
    ])
    expect(
      matchAssetVulnerabilities(
        { vendor: 'Rockwell Automation', model: '1756-ENBT module', firmwareVersion: '1.2' },
        [{ cve: document.cve, status: 'CSAF', affected: document.set.affected as never }],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
  })

  it('matches CSAF all-version ranges only with recorded version and exact product evidence', () => {
    const asset = {
      vendor: 'Rockwell Automation',
      model: '1756-ENBT module',
      firmwareVersion: '1.2',
    }
    const entry = {
      part: 'a',
      product: '1756-ENBT module',
      vendor: 'Rockwell Automation',
      version: 'vers:all/*',
    }
    const candidate = { cve: 'CVE-2025-10478', status: 'CSAF', affected: [entry] }
    expect(matchAssetVulnerabilities(asset, [candidate])).toMatchObject([
      { confidence: 'supported', constraint: 'all versions' },
    ])
    expect(
      matchAssetVulnerabilities(asset, [
        { ...candidate, affected: [{ ...entry, version: 'vers:all/' }] },
      ]),
    ).toMatchObject([{ confidence: 'supported' }])
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: undefined }, [candidate]),
    ).toEqual([])
    expect(
      matchAssetVulnerabilities({ ...asset, model: '1756-EN2T module' }, [candidate]),
    ).toMatchObject([{ confidence: 'potential' }])
    expect(
      matchAssetVulnerabilities(asset, [
        { ...candidate, affected: [{ ...entry, conditional: true }] },
      ]),
    ).toMatchObject([{ confidence: 'potential' }])
    expect(matchAssetVulnerabilities(asset, [{ ...candidate, status: 'Modified' }])).toMatchObject([
      { confidence: 'potential' },
    ])
  })

  it('matches only bounded numeric CSAF semver intervals with a recorded three-part version', () => {
    const [document] = parseCsafDocument({
      document: { csaf_version: '2.0' },
      product_tree: {
        branches: [
          {
            category: 'vendor',
            name: 'Rockwell Automation',
            branches: [
              {
                category: 'product_name',
                name: '1756-ENBT module',
                branches: [
                  {
                    category: 'product_version_range',
                    name: 'vers:semver/>=2.0.0|<2.14.1',
                    product: { product_id: 'P1' },
                  },
                ],
              },
            ],
          },
        ],
      },
      vulnerabilities: [{ cve: 'CVE-2099-0344', product_status: { known_affected: ['P1'] } }],
    })
    expect(document.set.affected).toMatchObject([
      {
        version: '*',
        versionScheme: 'semver',
        versionStartIncluding: '2.0.0',
        versionEndExcluding: '2.14.1',
      },
    ])
    const candidate = {
      cve: document.cve,
      status: 'CSAF',
      affected: document.set.affected as never,
    }
    const asset = { vendor: 'Rockwell Automation', model: '1756-ENBT module' }
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: 'V2.14.0' }, [candidate]),
    ).toMatchObject([{ confidence: 'supported' }])
    expect(matchAssetVulnerabilities({ ...asset, firmwareVersion: '2.14.1' }, [candidate])).toEqual(
      [],
    )
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: '2.14' }, [candidate]),
    ).toMatchObject([{ confidence: 'potential' }])
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: '2.14.0' }, [
        {
          ...candidate,
          affected: [
            {
              ...(document.set.affected as object[])[0],
              version: 'vers:semver/>=2.0.0|!=2.13.0|<2.14.1',
            },
          ] as never,
        },
      ]),
    ).toMatchObject([{ confidence: 'potential' }])
  })

  it('compares bounded CSAF intdot ranges with numeric dotted firmware versions', () => {
    const [document] = parseCsafDocument({
      document: { csaf_version: '2.0' },
      product_tree: {
        branches: [
          {
            category: 'vendor',
            name: 'Siemens',
            branches: [
              {
                category: 'product_name',
                name: 'SCALANCE X208 firmware',
                branches: [
                  {
                    category: 'product_version_range',
                    name: 'vers:intdot/>=3.0|<4.0',
                    product: { product_id: 'P1' },
                  },
                ],
              },
            ],
          },
        ],
      },
      vulnerabilities: [{ cve: 'CVE-2099-0344', product_status: { known_affected: ['P1'] } }],
    })
    const candidate = {
      cve: document.cve,
      status: 'CSAF',
      affected: document.set.affected as never,
    }
    const asset = { model: 'SCALANCE X208', vendor: 'Siemens' }

    expect(document.set.affected).toMatchObject([
      {
        version: '*',
        versionScheme: 'intdot',
        versionStartIncluding: '3.0',
        versionEndExcluding: '4.0',
      },
    ])
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: 'V03.01.01' }, [candidate]),
    ).toMatchObject([{ confidence: 'supported' }])
    for (const firmwareVersion of ['V4.05', 'V04.04.00'])
      expect(matchAssetVulnerabilities({ ...asset, firmwareVersion }, [candidate])).toEqual([])
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: 'V3.2-beta' }, [candidate]),
    ).toMatchObject([{ confidence: 'potential' }])
  })

  it('falls back to an unmatchable literal for malformed or duplicate-bound intdot constraints', () => {
    const parseRange = (name: string) =>
      parseCsafDocument({
        document: { csaf_version: '2.0' },
        product_tree: {
          branches: [
            {
              category: 'vendor',
              name: 'Siemens',
              branches: [
                {
                  category: 'product_name',
                  name: 'SCALANCE X208 firmware',
                  branches: [
                    { category: 'product_version_range', name, product: { product_id: 'P1' } },
                  ],
                },
              ],
            },
          ],
        },
        vulnerabilities: [{ cve: 'CVE-2099-0345', product_status: { known_affected: ['P1'] } }],
      })[0]!
    // A malformed constraint never becomes a version range.
    expect(parseRange('vers:intdot/>=3.0|oops').set.affected).toMatchObject([
      { version: 'vers:intdot/>=3.0|oops' },
    ])
    // Two bounds of the same kind cannot describe one range.
    expect(parseRange('vers:intdot/>=3.0|>=4.0').set.affected).toMatchObject([
      { version: 'vers:intdot/>=3.0|>=4.0' },
    ])
  })

  it('does not confirm a CVE when CSAF explicitly excludes the same recorded product version', () => {
    const asset = {
      vendor: 'Rockwell Automation',
      model: '1756-ENBT module',
      firmwareVersion: '1.2',
    }
    const affected = {
      part: 'a',
      product: '1756-ENBT module',
      vendor: 'Rockwell Automation',
      version: '*',
    }
    expect(
      matchAssetVulnerabilities(asset, [
        {
          cve: 'CVE-2099-0344',
          status: 'Analyzed',
          affected: [{ ...affected, simple: true }],
          csafNotAffected: [{ ...affected, version: '1.2' }],
        },
      ]),
    ).toMatchObject([
      { confidence: 'potential', reason: expect.stringContaining('conflicting affected') },
    ])
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: '1.3' }, [
        {
          cve: 'CVE-2099-0344',
          status: 'Analyzed',
          affected: [{ ...affected, simple: true }],
          csafNotAffected: [{ ...affected, version: '1.2' }],
        },
      ]),
    ).toMatchObject([{ confidence: 'supported' }])
    expect(
      matchAssetVulnerabilities({ ...asset, model: '1756-ENBT module / 1756-EN2T module' }, [
        {
          cve: 'CVE-2099-0344',
          status: 'Analyzed',
          affected: [{ ...affected, simple: true }],
          csafNotAffected: [{ ...affected, product: '1756-EN2T module', version: '1.2' }],
        },
      ]),
    ).toMatchObject([{ confidence: 'supported' }])
    expect(
      matchAssetVulnerabilities(
        { vendor: 'Siemens AG', model: 'S7-1500 CPU', firmwareVersion: '2.8' },
        [
          {
            cve: 'CVE-2099-0344',
            status: 'Analyzed',
            affected: [
              {
                part: 'o',
                product: 's7-1500_cpu_firmware',
                vendor: 'siemens',
                version: '*',
                simple: true,
              },
            ],
            csafNotAffected: [
              {
                part: 'a',
                product: 'S7-1500 CPU',
                vendor: 'Siemens AG',
                version: '2.8',
              },
            ],
          },
        ],
      ),
    ).toMatchObject([{ confidence: 'potential', reason: expect.stringContaining('conflicting') }])
    // Not-affected evidence for a different version of the same product must
    // not cancel the affected match; embedded model versions can yield several.
    expect(
      matchAssetVulnerabilities({ vendor: 'Siemens AG', model: 'S7-1500 CPU V2.8 V4.0' }, [
        {
          cve: 'CVE-2099-0344',
          status: 'CSAF',
          affected: [
            {
              part: 'a',
              product: 's7-1500_cpu_firmware',
              vendor: 'siemens',
              version: '*',
              versionEndExcluding: '3.0',
              simple: true,
            },
          ],
          csafNotAffected: [
            {
              part: 'a',
              product: 's7-1500_cpu_firmware',
              vendor: 'siemens',
              version: '*',
              versionStartIncluding: '4.0',
              simple: true,
            },
          ],
        },
      ]),
    ).toMatchObject([{ confidence: 'supported', version: 'V2.8' }])
  })

  it('does not apply hardware not-affected evidence to a firmware match', () => {
    expect(
      matchAssetVulnerabilities(
        {
          vendor: 'Rockwell Automation',
          model: '1756-ENBT module',
          firmwareVersion: '1.2',
          hardwareVersion: '1.2',
        },
        [
          {
            cve: 'CVE-2099-0344',
            status: 'Analyzed',
            affected: [
              {
                part: 'a',
                product: '1756-ENBT module_firmware',
                vendor: 'Rockwell Automation',
                version: '*',
                simple: true,
              },
            ],
            csafNotAffected: [
              {
                part: 'h',
                product: '1756-ENBT module_hardware',
                vendor: 'Rockwell Automation',
                version: '1.2',
              },
            ],
          },
        ],
      ),
    ).toMatchObject([{ confidence: 'supported', versionEvidence: 'firmware version' }])
  })

  it('requires matching Siemens model identity and honors exact CSAF exclusions of broad matches', () => {
    const x216 = {
      firmwareVersion: 'V4.05',
      model: 'SCALANCE XC216',
      orderNumber: '6GK5 216-0BA00-2AC2',
      vendor: 'Siemens',
    }
    const cve = 'CVE-2099-0344'
    const wrongProducts = [
      'SCALANCE S615',
      'SCALANCE XCH328',
      'SCALANCE WAB762-1',
      'SCALANCE M874-2',
      'SCALANCE X216',
      'SCALANCE XC208',
      'SCALANCE X208PRO',
    ]
    for (const product of wrongProducts)
      expect(
        matchAssetVulnerabilities(x216, [
          {
            cve,
            status: 'CSAF',
            affected: [
              {
                part: 'a',
                product: product.toLowerCase().replaceAll(' ', '_') + '_firmware',
                vendor: 'siemens',
                version: '*',
              },
            ],
          },
        ]),
      ).toEqual([])

    const series = {
      cve,
      status: 'CSAF',
      affected: [
        {
          part: 'a',
          product: 'scalance_x-200_series_firmware',
          vendor: 'siemens',
          version: '*',
        },
      ],
    }
    expect(
      matchAssetVulnerabilities(
        { model: 'SCALANCE X208', vendor: 'Siemens', firmwareVersion: 'V4.05' },
        [series],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
    expect(
      matchAssetVulnerabilities(
        { model: 'SCALANCE XCH328', vendor: 'Siemens', firmwareVersion: 'V4.05' },
        [series],
      ),
    ).toEqual([])

    const familyList = {
      ...series,
      affected: [
        {
          ...series.affected[0],
          product: 'scalance_m-800_/_s615_firmware',
        },
      ],
    }
    expect(
      matchAssetVulnerabilities(
        { model: 'SCALANCE S615', vendor: 'Siemens', firmwareVersion: 'V4.05' },
        [familyList],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
    expect(
      matchAssetVulnerabilities(
        { model: 'SCALANCE X208', vendor: 'Siemens', firmwareVersion: 'V4.05' },
        [familyList],
      ),
    ).toEqual([])

    const legacyFirmware = {
      ...parseCpe('cpe:2.3:o:siemens:6gk5216-0ba00-2aa3_firmware:*:*:*:*:*:*:*:*')!,
      orderNumber: undefined,
    }
    expect(
      matchAssetVulnerabilities(x216, [
        { cve, status: 'CSAF', affected: [{ ...legacyFirmware, version: '*' }] },
      ]),
    ).toEqual([])
    // An exact order number identifies the hardware even when the model string
    // shares no identity token with the product name.
    expect(
      matchAssetVulnerabilities({ ...x216, orderNumber: '6GK5 216-0BA00-2AA3' }, [
        {
          cve,
          status: 'CSAF',
          affected: [parseCpe('cpe:2.3:o:siemens:6gk5216-0ba00-2aa3_firmware:*:*:*:*:*:*:*:*')!],
        },
      ]),
    ).toMatchObject([{ confidence: 'supported', version: 'V4.05' }])
    // Dash-delimited variant segments stay connected to their base identity in
    // both directions instead of being rejected as different models.
    expect(
      matchAssetVulnerabilities({ ...x216, model: 'SCALANCE XC216-2' }, [
        {
          cve,
          status: 'Analyzed',
          affected: [
            {
              part: 'a',
              product: 'scalance_xc216_firmware',
              vendor: 'Siemens',
              version: '*',
              simple: true,
            },
          ],
        },
      ]),
    ).toMatchObject([{ confidence: 'supported', versionEvidence: 'firmware version' }])
    expect(
      matchAssetVulnerabilities(x216, [
        {
          cve,
          status: 'Analyzed',
          affected: [
            {
              part: 'a',
              product: 'scalance_xc216-2_firmware',
              vendor: 'Siemens',
              version: '*',
              simple: true,
            },
          ],
        },
      ]),
    ).toMatchObject([{ confidence: 'supported', versionEvidence: 'firmware version' }])
    expect(
      matchAssetVulnerabilities(x216, [
        {
          cve,
          affected: [
            {
              part: 'a',
              product: 'Siemens SCALANCE XC216 firmware',
              orderNumber: x216.orderNumber,
              vendor: 'Siemens',
              version: '*',
            },
          ],
          csafNotAffected: [
            {
              part: 'a',
              product: 'SCALANCE XC216',
              orderNumber: x216.orderNumber,
              vendor: 'Siemens',
              version: '4.05',
            },
          ],
        },
      ]),
    ).toMatchObject([
      { confidence: 'potential', reason: expect.stringContaining('conflicting affected') },
    ])

    const [document] = parseCsafDocument({
      document: { csaf_version: '2.0' },
      product_tree: {
        branches: [
          {
            category: 'vendor',
            name: 'Siemens',
            branches: [
              {
                category: 'product_name',
                name: 'SCALANCE',
                product: { product_id: 'FAMILY' },
              },
              {
                category: 'product_name',
                name: 'SCALANCE XC216',
                branches: [
                  {
                    category: 'product_version',
                    name: '4.05',
                    product: { product_id: 'CURRENT' },
                  },
                ],
              },
            ],
          },
        ],
      },
      vulnerabilities: [
        {
          cve,
          product_status: {
            known_affected: ['FAMILY'],
            known_not_affected: ['CURRENT', 'MISSING-PRODUCT'],
          },
        },
      ],
    })
    const candidate = {
      cve,
      status: 'CSAF',
      affected: document.set.affected as never,
      csafNotAffected: document.set.csafNotAffected as never,
      csafNotAffectedIncomplete: document.set.csafNotAffectedIncomplete as boolean,
    }
    expect(candidate.csafNotAffectedIncomplete).toBe(true)
    expect(matchAssetVulnerabilities(x216, [candidate])).toMatchObject([
      {
        confidence: 'potential',
        reason: expect.stringContaining('not-affected'),
      },
    ])
    expect(
      matchAssetVulnerabilities({ ...x216, model: 'SCALANCE X208', orderNumber: undefined }, [
        candidate,
      ]),
    ).toMatchObject([
      { confidence: 'potential', reason: expect.stringContaining('could not be checked') },
    ])
    expect(
      matchAssetVulnerabilities(
        { ...x216, model: 'SCALANCE X208 / SCALANCE XC216', orderNumber: undefined },
        [
          {
            cve,
            status: 'Analyzed',
            affected: [
              {
                part: 'a',
                product: 'SCALANCE',
                vendor: 'Siemens',
                version: '*',
              },
            ],
            csafNotAffected: [
              {
                part: 'a',
                product: 'SCALANCE XC216',
                vendor: 'Siemens',
                version: '4.05',
              },
            ],
          },
        ],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
  })

  it('parses the CISA KEV catalog', async () => {
    const catalog = parseCisaCatalog(await kevCatalog())
    expect(catalog.catalogVersion).toBe('2026.09.10')
    expect(catalog.dateReleased).toBeInstanceOf(Date)
    expect(catalog.documents.map(({ cve }) => cve)).toEqual(['CVE-2099-0001', 'CVE-2099-0008'])

    const [exploited] = catalog.documents
    expect(exploited.set).toMatchObject({
      knownExploited: true,
      kevProduct: 'SIMATIC S7-1500',
      kevRansomwareUse: 'Known',
      kevVendor: 'Siemens',
    })
    expect(exploited.set.kevDateAdded).toBeInstanceOf(Date)
    expect(exploited.setOnInsert).toMatchObject({
      products: ['simatics71500'],
    })
    expect(catalog.documents[1].setOnInsert).toMatchObject({
      products: ['exampleproduct'],
    })

    expect(() => parseCisaCatalog(undefined)).toThrow('expected catalog schema')
    expect(() =>
      parseCisaCatalog({
        catalogVersion: '1',
        count: 1,
        dateReleased: '2026-09-10T14:00:00.000Z',
        vulnerabilities: [{ cveID: 'bad' }],
      }),
    ).toThrow('invalid entry')
    expect(() =>
      parseCisaCatalog({
        catalogVersion: '1',
        count: 1,
        dateReleased: '2026-09-10T14:00:00.000Z',
        vulnerabilities: [],
      }),
    ).toThrow('count does not match')
  })

  it('discovers and parses CSAF 2.0 provider advisories', async () => {
    expect(parseCsafAggregator(await csafAggregator())).toEqual([
      'https://aggregator.certvde.com/.well-known/csaf-aggregator/example/provider-metadata.json',
    ])
    expect(parseCsafProviderMetadata(await csafProviderMetadata())).toEqual([
      'https://aggregator.certvde.com/.well-known/csaf-aggregator/example/white/feed.json',
    ])
    expect(parseRolieFeed(await csafRolie())).toMatchObject({
      updated: '2026-09-11T06:30:00Z',
      entries: [
        {
          url: 'https://aggregator.certvde.com/.well-known/csaf-aggregator/example/white/2026/example-2026-001.json',
        },
      ],
    })
    expect(parseCsafDocument(await csafDocument())).toMatchObject([
      {
        cve: 'CVE-2099-0100',
        set: {
          affected: [
            {
              part: 'a',
              product: 'CSAF Test Controller',
              vendor: 'CSAF Test Vendor',
              version: '*',
              versionEndExcluding: '34.015',
            },
          ],
          cvssScore: 8.8,
          cvssSeverity: 'HIGH',
          status: 'CSAF',
        },
      },
    ])

    expect(() => parseCsafAggregator({ aggregator_version: '1.0' })).toThrow('version 2.0')
    expect(() =>
      parseCsafAggregator({
        aggregator_version: '2.0',
        csaf_providers: Array.from({ length: 101 }, () => ({})),
      }),
    ).toThrow('provider limit')
    expect(() => parseCsafProviderMetadata({ metadata_version: '2.0' })).toThrow('metadata')
    expect(() => parseRolieFeed({ feed: { entry: [], updated: 'invalid' } })).toThrow('ROLIE')
    expect(() =>
      parseRolieFeed({
        feed: {
          entry: [
            {
              updated: '2026-09-11T06:30:00Z',
              content: { src: 'http://example.test/advisory.json' },
            },
          ],
          updated: '2026-09-11T06:30:00Z',
        },
      }),
    ).toThrow('invalid entry')
    expect(() => parseCsafDocument({ document: {}, vulnerabilities: [] })).toThrow('version 2.0')
    expect(
      parseCsafAggregator({
        aggregator_version: '2.0',
        csaf_providers: [{ mirrors: ['https://feeds.vendor.org/csaf/provider.json'] }],
      }),
    ).toEqual(['https://feeds.vendor.org/csaf/provider.json'])
    expect(
      parseCsafAggregator({
        aggregator_version: '2.0',
        csaf_providers: [
          { metadata: { url: 'https://feeds.vendor.org/csaf/provider-metadata.json' } },
        ],
      }),
    ).toEqual(['https://feeds.vendor.org/csaf/provider-metadata.json'])
    const directory = 'https://feeds.vendor.org/csaf/'
    const providerMetadata = {
      metadata_version: '2.0',
      distributions: [{ directory_url: directory }],
    }
    expect(parseCsafDirectoryMetadata(providerMetadata)).toEqual([directory])
    expect(parseCsafDirectoryIndex('2026/notice.json\n', directory)).toEqual([
      'https://feeds.vendor.org/csaf/2026/notice.json',
    ])
    expect(() => parseCsafDirectoryIndex('../notice.json', directory)).toThrow('invalid path')
    expect(() => parseCsafDirectoryIndex('//other.example/notice.json', directory)).toThrow(
      'invalid path',
    )
    expect(() => parseCsafDirectoryIndex('http://[', directory)).toThrow('invalid path')
    expect(() => parseCsafDirectoryIndex(null, directory)).toThrow('index is invalid')
    expect(csafDirectoryFileURL('https://feeds.vendor.org/csaf', 'index.txt')).toBe(
      'https://feeds.vendor.org/csaf/index.txt',
    )
    expect(validateCsafFeedURL('https://feeds.vendor.org/csaf/feed.json')).toBe(true)
    expect(validateCsafFeedURL('not a URL')).toContain('valid HTTPS URL')
    expect(validateCustomCsafFeeds(Array(MAX_CUSTOM_CSAF_FEEDS + 1).fill(null))).toContain(
      'no more than',
    )
    expect(validateCustomCsafFeeds([null])).toContain('needs a name')
    for (const url of [
      'http://feeds.vendor.org/feed.json',
      'https://127.0.0.1/feed.json',
      'https://feeds.vendor.org/feed.json?token=secret',
      'https://user:pass@feeds.vendor.org/feed.json',
    ])
      expect(validateCsafFeedURL(url)).not.toBe(true)
    expect(
      validateCustomCsafFeeds([
        { name: 'Vendor feed', type: 'rolie', url: 'https://feeds.vendor.org/csaf/feed.json' },
      ]),
    ).toBe(true)
    expect(
      validateCustomCsafFeeds([
        { name: 'One', type: 'rolie', url: 'https://feeds.vendor.org/csaf/feed.json' },
        { name: 'Two', type: 'rolie', url: 'https://feeds.vendor.org/csaf/feed.json' },
      ]),
    ).toContain('unique')
    expect(isPublicFeedAddress('8.8.8.8')).toBe(true)
    expect(isPublicFeedAddress('127.0.0.1')).toBe(false)
    expect(isPublicFeedAddress('::1')).toBe(false)
    expect(isPublicFeedAddress('fd00::1')).toBe(false)
    expect(isPublicFeedAddress('2606:4700:4700::1111')).toBe(true)
    expect(isPublicFeedAddress('::ffff:8.8.8.8')).toBe(false)
    expect(isPublicFeedAddress('2001:db8::1')).toBe(false)
    expect(isPublicFeedAddress('192.0.2.1')).toBe(false)
    expect(isPublicFeedAddress('224.0.0.1')).toBe(false)
  })

  it('discovers aggregator providers, ROLIE feeds, and directory distributions', async () => {
    const customURL = 'https://feeds.vendor.org/csaf/feed.json'
    const customAggregatorURL = 'https://feeds.vendor.org/csaf/aggregator.json'
    const customProviderURL = 'https://feeds.vendor.org/csaf/provider-metadata.json'
    const customProviderFeedURL = 'https://feeds.vendor.org/csaf/provider-feed.json'
    const customAdvisoryURL = 'https://feeds.vendor.org/csaf/2026/vendor-2026-001.json'
    const isidatenProviderURL = 'https://directory.vendor.org/csaf/provider-metadata.json'
    const directoryURL = 'https://directory.vendor.org/csaf/'
    const directoryAdvisoryURL = `${directoryURL}2026/vendor-directory-001.json`
    const isidatenAggregator = {
      aggregator_version: '2.0',
      csaf_providers: [{ metadata: { url: isidatenProviderURL } }],
    }
    const directoryProvider = {
      metadata_version: '2.0',
      distributions: [{ directory_url: directoryURL }],
    }
    const customRolie = JSON.parse(JSON.stringify(await csafRolie())) as {
      feed: { updated: string; entry: { updated: string; content: { src: string } }[] }
    }
    customRolie.feed.updated = '2026-09-12T06:30:00Z'
    customRolie.feed.entry[0].content.src = customAdvisoryURL
    const customAggregator = JSON.parse(JSON.stringify(await csafAggregator())) as {
      csaf_providers: { mirrors: string[] }[]
    }
    customAggregator.csaf_providers[0].mirrors = [customProviderURL]
    const customProvider = JSON.parse(JSON.stringify(await csafProviderMetadata())) as {
      distributions: { rolie: { feeds: { url: string }[] } }[]
    }
    customProvider.distributions[0].rolie.feeds[0].url = customProviderFeedURL
    const customFeeds = [
      { name: 'Vendor aggregator', type: 'aggregator' as const, url: customAggregatorURL },
      { name: 'Vendor provider', type: 'provider-metadata' as const, url: customProviderURL },
      { name: 'Vendor ROLIE', type: 'rolie' as const, url: customURL },
    ]
    const requested: string[] = []
    const snapshot = await loadCsafSnapshot(
      async (url) => {
        requested.push(url)
        if (url === CSAF_AGGREGATOR_URL) return Buffer.from(JSON.stringify(await csafAggregator()))
        if (url === ISIDATEN_CSAF_AGGREGATOR_URL)
          return Buffer.from(JSON.stringify(isidatenAggregator))
        if (url === customAggregatorURL) return Buffer.from(JSON.stringify(customAggregator))
        if (url === customProviderURL) return Buffer.from(JSON.stringify(customProvider))
        if (url === isidatenProviderURL) return Buffer.from(JSON.stringify(directoryProvider))
        if (url === csafDirectoryFileURL(directoryURL, 'index.txt'))
          return Buffer.from('2026/vendor-directory-001.json\n')
        if (url === csafDirectoryFileURL(directoryURL, 'changes.csv'))
          return Buffer.from('2026/vendor-directory-001.json,2026-09-12T06:30:00Z\n')
        if (url.endsWith('/provider-metadata.json'))
          return Buffer.from(JSON.stringify(await csafProviderMetadata()))
        if (
          url === customURL ||
          url === customProviderFeedURL ||
          url.endsWith('/feed.json') ||
          CISA_CSAF_FEED_URLS.includes(url as never)
        )
          return Buffer.from(JSON.stringify(url === customURL ? customRolie : await csafRolie()))
        if (url.endsWith('.json')) return Buffer.from(JSON.stringify(await csafDocument()))
        throw new Error(`Unexpected feed URL: ${url}`)
      },
      {},
      customFeeds,
    )
    expect(requested).toContain(customURL)
    expect(requested).toContain(customAggregatorURL)
    expect(requested).toContain(customProviderFeedURL)
    expect(requested).toContain(customAdvisoryURL)
    expect(requested).toContain(ISIDATEN_CSAF_AGGREGATOR_URL)
    expect(requested).toContain(isidatenProviderURL)
    expect(requested).toContain(csafDirectoryFileURL(directoryURL, 'index.txt'))
    expect(requested).toContain(csafDirectoryFileURL(directoryURL, 'changes.csv'))
    expect(requested).toContain(directoryAdvisoryURL)
    expect(snapshot.state[`directory:${directoryURL}`]).toBeTruthy()
    expect(snapshot.state[customURL]).toBe('2026-09-12T06:30:00Z')
    expect(snapshot.documents).toHaveLength(1)
  })

  it('hands CSAF advisories to the importer as soon as each batch is downloaded', async () => {
    const entries = Array.from({ length: 11 }, (_, index) => ({
      content: {
        src: `https://aggregator.certvde.com/.well-known/csaf-aggregator/example/white/2026/example-${index}.json`,
      },
      updated: '2026-09-11T06:00:00Z',
    }))
    const requested: string[] = []
    const batches: string[][] = []
    const snapshot = await loadCsafSnapshot(
      async (url) => {
        requested.push(url)
        if (url === CSAF_AGGREGATOR_URL) return Buffer.from(JSON.stringify(await csafAggregator()))
        if (url === ISIDATEN_CSAF_AGGREGATOR_URL)
          return Buffer.from(JSON.stringify(emptyCsafAggregator()))
        if (url.endsWith('/provider-metadata.json'))
          return Buffer.from(JSON.stringify(await csafProviderMetadata()))
        if (url.endsWith('/feed.json') || CISA_CSAF_FEED_URLS.includes(url as never))
          return Buffer.from(
            JSON.stringify({ feed: { entry: entries, updated: '2026-09-11T06:30:00Z' } }),
          )
        if (url.endsWith('.json')) return Buffer.from(JSON.stringify(await csafDocument()))
        throw new Error(`Unexpected feed URL: ${url}`)
      },
      {},
      [],
      async (batch) => {
        batches.push(batch.files.map(({ file }) => file))
        if (batches.length === 1)
          expect(
            requested.filter((url) => url.includes('/example/white/2026/example-')).length,
          ).toBe(10)
      },
    )

    expect(snapshot.changed).toBe(true)
    expect(snapshot.documents).toBeUndefined()
    expect(batches.map((files) => files.length)).toEqual([10, 1])
  })

  it('skips CSAF documents the publisher lists but does not serve', async () => {
    const unavailable = Object.assign(new Error('responded with 404.'), { status: 404 })
    const routing = (document: (url: string) => Promise<Buffer>) => async (url: string) => {
      if (url === CSAF_AGGREGATOR_URL) return Buffer.from(JSON.stringify(await csafAggregator()))
      if (url === ISIDATEN_CSAF_AGGREGATOR_URL)
        return Buffer.from(JSON.stringify(emptyCsafAggregator()))
      if (url.endsWith('/provider-metadata.json'))
        return Buffer.from(JSON.stringify(await csafProviderMetadata()))
      if (url.endsWith('/feed.json') || CISA_CSAF_FEED_URLS.includes(url as never))
        return Buffer.from(JSON.stringify(await csafRolie()))
      return document(url)
    }

    const snapshot = await loadCsafSnapshot(
      routing(async (url) => {
        // CISA's IT feed listed an advisory that its repository never served.
        if (url.endsWith('example-2026-001.json')) throw unavailable
        throw new Error(`${url} is unavailable`)
      }),
      {},
    )
    expect(snapshot.documents).toEqual([])
    expect(snapshot.unavailable).toEqual([
      'https://aggregator.certvde.com/.well-known/csaf-aggregator/example/white/2026/example-2026-001.json',
    ])

    // A 404 is only believed after a second request, so one flaky response keeps the advisory.
    let attempts = 0
    const flaky = await loadCsafSnapshot(
      routing(async (url) => {
        if (!url.endsWith('example-2026-001.json')) throw new Error(`${url} is unavailable`)
        attempts += 1
        if (attempts === 1) throw unavailable
        return Buffer.from(JSON.stringify(await csafDocument()))
      }),
      {},
    )
    expect(flaky.documents).toHaveLength(1)
    expect(flaky.unavailable).toEqual([])

    // A refused connection or any other failure is reported and skipped, so readable documents
    // still import and the caller merges them instead of deleting existing records.
    const failed = await loadCsafSnapshot(
      routing(async (url) => {
        throw new Error(`${url} is unavailable`)
      }),
      {},
    )
    expect(failed.documents).toEqual([])
    expect(failed.invalid).toContain(
      'https://aggregator.certvde.com/.well-known/csaf-aggregator/example/white/2026/example-2026-001.json',
    )
  })

  it('retains the previous CSAF snapshot when publishers stop serving many documents', async () => {
    const entries = Array.from({ length: MAX_CSAF_UNAVAILABLE + 1 }, (_, index) => ({
      content: {
        src: `https://aggregator.certvde.com/.well-known/csaf-aggregator/example/white/2026/example-${index}.json`,
      },
      updated: '2026-09-11T06:00:00Z',
    }))
    await expect(
      loadCsafSnapshot(async (url) => {
        if (url === CSAF_AGGREGATOR_URL) return Buffer.from(JSON.stringify(await csafAggregator()))
        if (url === ISIDATEN_CSAF_AGGREGATOR_URL)
          return Buffer.from(JSON.stringify(emptyCsafAggregator()))
        if (url.endsWith('/provider-metadata.json'))
          return Buffer.from(JSON.stringify(await csafProviderMetadata()))
        if (url.endsWith('/feed.json') || CISA_CSAF_FEED_URLS.includes(url as never))
          return Buffer.from(
            JSON.stringify({ feed: { entry: entries, updated: '2026-09-11T06:30:00Z' } }),
          )
        throw Object.assign(new Error(`${url} responded with 404.`), { status: 404 })
      }, {}),
    ).rejects.toThrow('do not serve')
  })

  it('reports malformed CSAF metadata and feeds instead of failing the snapshot', async () => {
    const badAggregatorURL = 'https://feeds.vendor.org/csaf/bad-aggregator.json'
    const badProviderURL = 'https://feeds.vendor.org/csaf/bad-provider.json'
    const providerSourceURL = 'https://feeds.vendor.org/csaf/provider-source.json'
    const providerMetadataURL = 'https://feeds.vendor.org/csaf/provider-metadata.json'
    const customFeeds = [
      { name: 'Bad aggregator', type: 'aggregator' as const, url: badAggregatorURL },
      { name: 'Bad provider', type: 'provider-metadata' as const, url: badProviderURL },
      { name: 'Provider source', type: 'aggregator' as const, url: providerSourceURL },
    ]
    const emptyFeed = Buffer.from(
      JSON.stringify({ feed: { updated: '2026-09-10T00:00:00Z', entry: [] } }),
    )
    const snapshot = await loadCsafSnapshot(
      async (url) => {
        if (url === CSAF_AGGREGATOR_URL) return Buffer.from('{}')
        if (url === ISIDATEN_CSAF_AGGREGATOR_URL)
          throw Object.assign(new Error('Missing offline aggregator.'), {
            code: MISSING_OFFLINE_FILE,
          })
        if (url === badAggregatorURL)
          return Buffer.from(JSON.stringify({ aggregator_version: '1.0' }))
        if (url === badProviderURL) return Buffer.from(JSON.stringify({ metadata_version: '1.0' }))
        if (url === providerSourceURL)
          return Buffer.from(
            JSON.stringify({
              aggregator_version: '2.0',
              csaf_providers: [{ mirrors: [providerMetadataURL] }],
            }),
          )
        if (url === providerMetadataURL)
          return Buffer.from(JSON.stringify({ metadata_version: '1.0' }))
        if (url === CISA_CSAF_FEED_URLS[0]) return Buffer.from('{}')
        if (url === CISA_CSAF_FEED_URLS[1]) return emptyFeed
        throw new Error(`Unexpected feed URL: ${url}`)
      },
      {},
      customFeeds,
    )
    expect(snapshot.invalid).toEqual(
      expect.arrayContaining([
        CSAF_AGGREGATOR_URL,
        badAggregatorURL,
        badProviderURL,
        providerMetadataURL,
        CISA_CSAF_FEED_URLS[0],
      ]),
    )
    expect(snapshot.missing).toContain(ISIDATEN_CSAF_AGGREGATOR_URL)
    expect(snapshot.documents).toEqual([])
  })

  it('bounds CSAF directory feeds and reports unreadable directory files', async () => {
    const providerURL = 'https://feeds.vendor.org/csaf/directories.json'
    const customFeeds = [
      { name: 'Directories', type: 'provider-metadata' as const, url: providerURL },
    ]
    const emptyAggregator = Buffer.from(JSON.stringify(emptyCsafAggregator()))
    const emptyFeed = Buffer.from(
      JSON.stringify({ feed: { updated: '2026-09-10T00:00:00Z', entry: [] } }),
    )
    const provider = (distributions: { directory_url: string }[]) =>
      Buffer.from(JSON.stringify({ metadata_version: '2.0', distributions }))

    await expect(
      loadCsafSnapshot(
        async (url) => {
          if (url === CSAF_AGGREGATOR_URL || url === ISIDATEN_CSAF_AGGREGATOR_URL)
            return emptyAggregator
          if (url === providerURL)
            return provider(
              Array.from({ length: MAX_CSAF_DIRECTORY_FEEDS + 1 }, (_, index) => ({
                directory_url: `https://directory.vendor.org/d${index}/`,
              })),
            )
          throw new Error(`Unexpected feed URL: ${url}`)
        },
        {},
        customFeeds,
      ),
    ).rejects.toThrow('directory feed limit')

    const missingDirectory = 'https://directory.vendor.org/missing/'
    const invalidDirectory = 'https://directory.vendor.org/invalid/'
    const snapshot = await loadCsafSnapshot(
      async (url) => {
        if (url === CSAF_AGGREGATOR_URL || url === ISIDATEN_CSAF_AGGREGATOR_URL)
          return emptyAggregator
        if (url === providerURL)
          return provider([
            { directory_url: missingDirectory },
            { directory_url: invalidDirectory },
          ])
        if (url === csafDirectoryFileURL(missingDirectory, 'index.txt'))
          throw Object.assign(new Error('Missing directory index.'), {
            code: MISSING_OFFLINE_FILE,
          })
        if (url === csafDirectoryFileURL(invalidDirectory, 'index.txt'))
          throw new Error('Broken directory index.')
        if (CISA_CSAF_FEED_URLS.includes(url as never)) return emptyFeed
        throw new Error(`Unexpected feed URL: ${url}`)
      },
      {},
      customFeeds,
    )
    expect(snapshot.missing).toContain(missingDirectory)
    expect(snapshot.invalid).toContain(invalidDirectory)
  })

  it('stops CSAF document discovery at the catalog limit', async () => {
    const directoryURL = 'https://directory.vendor.org/csaf/'
    const providerURL = 'https://feeds.vendor.org/csaf/directories.json'
    const customFeeds = [
      { name: 'Directories', type: 'provider-metadata' as const, url: providerURL },
    ]
    const updated = '2026-09-10T00:00:00Z'
    const emptyAggregator = Buffer.from(JSON.stringify(emptyCsafAggregator()))
    const provider = Buffer.from(
      JSON.stringify({
        metadata_version: '2.0',
        distributions: [{ directory_url: directoryURL }],
      }),
    )
    const emptyFeed = Buffer.from(JSON.stringify({ feed: { updated, entry: [] } }))
    const entries = Array.from({ length: MAX_CSAF_DOCUMENTS }, (_, index) => ({
      content: {
        src: `https://aggregator.certvde.com/.well-known/csaf-aggregator/example/white/2026/example-${index}.json`,
      },
      updated,
    }))
    const fullFeed = Buffer.from(JSON.stringify({ feed: { updated, entry: entries } }))

    const skippedDirectory = await loadCsafSnapshot(
      async (url) => {
        if (url === CSAF_AGGREGATOR_URL || url === ISIDATEN_CSAF_AGGREGATOR_URL)
          return emptyAggregator
        if (url === providerURL) return provider
        if (url === CISA_CSAF_FEED_URLS[0]) return fullFeed
        if (url === CISA_CSAF_FEED_URLS[1]) return emptyFeed
        throw new Error(`Unexpected feed URL: ${url}`)
      },
      {
        [CISA_CSAF_FEED_URLS[0]]: updated,
        [CISA_CSAF_FEED_URLS[1]]: updated,
      },
      customFeeds,
    )
    expect(skippedDirectory.changed).toBe(false)
    expect(skippedDirectory.invalid).toContain(directoryURL)

    const index = Buffer.from(
      Array.from(
        { length: MAX_CSAF_DOCUMENTS + 1 },
        (_, position) => `2026/example-${position}.json`,
      ).join('\n'),
    )
    const changes = Buffer.from('2026/example-0.json,2026-09-12T06:30:00Z\n')
    const directoryState = createHash('sha256')
      .update(index)
      .update('\0')
      .update(changes)
      .digest('hex')
    const boundedDirectory = await loadCsafSnapshot(
      async (url) => {
        if (url === CSAF_AGGREGATOR_URL || url === ISIDATEN_CSAF_AGGREGATOR_URL)
          return emptyAggregator
        if (url === providerURL) return provider
        if (url === csafDirectoryFileURL(directoryURL, 'index.txt')) return index
        if (url === csafDirectoryFileURL(directoryURL, 'changes.csv')) return changes
        if (CISA_CSAF_FEED_URLS.includes(url as never)) return emptyFeed
        throw new Error(`Unexpected feed URL: ${url}`)
      },
      {
        [CISA_CSAF_FEED_URLS[0]]: updated,
        [CISA_CSAF_FEED_URLS[1]]: updated,
        [`directory:${directoryURL}`]: directoryState,
      },
      customFeeds,
    )
    expect(boundedDirectory.changed).toBe(false)
    expect(boundedDirectory.invalid).toContain(directoryURL)
  })

  it('maps every CSAF product-tree shape onto affected version constraints', () => {
    const ranged = (id: string, range: string) => ({
      category: 'product_version_range',
      name: range,
      product: { name: `Ranged Product ${range}`, product_id: id },
    })
    const documents = parseCsafDocument({
      document: { csaf_version: '2.0' },
      product_tree: {
        branches: [
          {
            category: 'vendor',
            name: 'Ranged Vendor',
            branches: [
              {
                branches: [
                  ranged('P1', '<1.5'),
                  ranged('P2', '<=2.0'),
                  ranged('P3', '>3.0'),
                  ranged('P4', '>=4.0'),
                  ranged('P5', '5.0'),
                ],
                category: 'product_name',
                name: 'Ranged Product',
              },
              {
                // A CPE under a version branch keeps the CPE identity and takes the branch bound.
                category: 'product_version',
                name: '6.0',
                product: {
                  name: 'CPE Product 6.0',
                  product_id: 'P6',
                  product_identification_helper: {
                    cpe: 'cpe:2.3:a:cpevendor:cpeproduct:9.9:*:*:*:*:*:*:*',
                  },
                },
              },
              {
                // A CPE with no surrounding version branch keeps its own CPE version.
                category: 'product_name',
                name: 'Bare CPE Product',
                product: {
                  name: 'Bare CPE Product',
                  product_id: 'P7',
                  product_identification_helper: {
                    cpe: 'cpe:2.3:o:barevendor:bareproduct:7.0:*:*:*:*:*:*:*',
                  },
                },
              },
            ],
          },
        ],
        full_product_names: [
          {
            name: 'Full CPE Product',
            product_id: 'P8',
            product_identification_helper: {
              cpe: 'cpe:2.3:a:fullvendor:fullproduct:8.0:*:*:*:*:*:*:*',
            },
          },
          // No CPE and no product id: nothing can be identified, so both are ignored.
          { name: 'Unidentified Product' },
          { name: 'No CPE Product', product_id: 'P9' },
        ],
      },
      vulnerabilities: [
        {
          cve: 'not-a-cve',
          product_status: { known_affected: ['P1'] },
        },
        {
          cve: 'CVE-2099-0300',
          notes: [{ category: 'other', text: 'Fallback note text' }],
          product_status: {
            known_affected: ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'P8', 'P9', 'missing'],
          },
          scores: [{ cvss_v4: { baseScore: 9.3 } }],
        },
        {
          cve: 'CVE-2099-0301',
          product_status: { known_affected: ['P1'] },
          scores: [{ cvss_v2: { baseScore: 4.4, baseSeverity: 'MEDIUM' } }],
        },
        {
          cve: 'CVE-2099-0302',
          product_status: { known_affected: ['P1'] },
          scores: [{ cvss_v3: {} }],
        },
      ],
    })

    expect(documents.map(({ cve }) => cve)).toEqual([
      'CVE-2099-0300',
      'CVE-2099-0301',
      'CVE-2099-0302',
    ])
    expect(documents[0].set.affected).toEqual([
      {
        part: 'a',
        product: 'Ranged Product',
        vendor: 'Ranged Vendor',
        version: '*',
        versionEndExcluding: '1.5',
      },
      {
        part: 'a',
        product: 'Ranged Product',
        vendor: 'Ranged Vendor',
        version: '*',
        versionEndIncluding: '2.0',
      },
      {
        part: 'a',
        product: 'Ranged Product',
        vendor: 'Ranged Vendor',
        version: '*',
        versionStartExcluding: '3.0',
      },
      {
        part: 'a',
        product: 'Ranged Product',
        vendor: 'Ranged Vendor',
        version: '*',
        versionStartIncluding: '4.0',
      },
      { part: 'a', product: 'Ranged Product', vendor: 'Ranged Vendor', version: '5.0' },
      { part: 'a', product: 'cpeproduct', vendor: 'cpevendor', version: '6.0' },
      { part: 'o', product: 'bareproduct', vendor: 'barevendor', version: '7.0' },
      { part: 'a', product: 'fullproduct', vendor: 'fullvendor', version: '8.0' },
    ])
    // A cvss_v4 metric without a severity still yields its score, and the note fallback is used.
    expect(documents[0].set).toMatchObject({ cvssScore: 9.3, description: 'Fallback note text' })
    expect(documents[0].set).not.toHaveProperty('cvssSeverity')
    expect(documents[1].set).toMatchObject({
      cvssScore: 4.4,
      cvssSeverity: 'MEDIUM',
      description: '',
    })
    // A metric without a base score contributes neither score nor severity.
    expect(documents[2].set).not.toHaveProperty('cvssScore')
    expect(documents[2].set).not.toHaveProperty('cvssSeverity')
  })

  it('reads quoted CSV fields containing commas, quotes, and newlines', () => {
    expect(parseCsv('a,b\r\n1,"x,y"\r\n')).toEqual([
      ['a', 'b'],
      ['1', 'x,y'],
    ])
    expect(parseCsv('"say ""hi""","line\nbreak"')).toEqual([['say "hi"', 'line\nbreak']])
    expect(parseCsv('')).toEqual([])
  })

  it('merges duplicate CSAF documents without duplicating affected products', () => {
    const affected = {
      part: 'a',
      product: 'controller',
      vendor: 'vendor',
      version: '*',
    }
    const merged = mergeCsafDocuments([
      {
        cve: 'CVE-2099-0400',
        set: { affected: [affected], description: 'first' },
      },
      {
        cve: 'CVE-2099-0400',
        set: {
          affected: [affected, { ...affected, versionEndExcluding: '2.0' }],
          description: 'second',
        },
      },
      {
        cve: 'CVE-2099-0401',
        set: { affected: [] },
      },
    ])

    expect(merged).toHaveLength(2)
    expect(merged[0]).toMatchObject({
      cve: 'CVE-2099-0400',
      set: {
        affected: [affected, { ...affected, versionEndExcluding: '2.0' }],
        description: 'second',
        products: ['controller'],
        productTokens: ['controller'],
      },
    })
    const excluded = Array.from({ length: 201 }, (_, index) => ({
      ...affected,
      version: `${index}.0`,
    }))
    const [truncated] = mergeCsafDocuments([
      {
        cve: 'CVE-2099-0400',
        set: { affected: [affected], csafNotAffected: excluded.slice(0, 101) },
      },
      { cve: 'CVE-2099-0400', set: { affected: [affected], csafNotAffected: excluded.slice(101) } },
    ])
    expect(truncated.set.csafNotAffectedIncomplete).toBe(true)
    expect(truncated.set.csafNotAffected).toHaveLength(200)
  })

  it('merges ICS Advisory Project rows per CVE and rejects malformed values', async () => {
    const result = parseIcsAdvisories(await icsCsv())
    expect(result.dateReleased).toEqual(new Date('2026-09-11T00:00:00.000Z'))
    expect(result.documents.map(({ cve }) => cve)).toEqual([
      'CVE-2099-0201',
      'CVE-2099-0202',
      'CVE-2099-0001',
      'CVE-2099-0210',
      'CVE-2099-0212',
    ])

    // Two advisories report CVE-2099-0201; the higher advisory score and the union of sectors win.
    expect(result.documents[0].set).toMatchObject({
      icsAdvisory: ['ICSA-26-001-01', 'ICSMA-26-002-01'],
      icsDistribution: 'Worldwide',
      icsHeadquarters: 'Germany',
      icsSectors: ['Critical Manufacturing', 'Energy', 'Chemical'],
    })
    expect(result.documents[0].setOnInsert).toMatchObject({
      cvssScore: 9.1,
      cvssSeverity: 'CRITICAL',
      description: 'CISA ICS advisory ICSA-26-001-01: Example Controller',
      modified: new Date('2026-09-11T00:00:00.000Z'),
      products: ['examplecontroller'],
      published: new Date('2026-08-01T00:00:00.000Z'),
      references: [
        'https://www.cisa.gov/news-events/ics-advisories/icsa-26-001-01',
        'https://www.cisa.gov/news-events/ics-advisories/icsma-26-002-01',
      ],
    })
    expect(result.documents[1].setOnInsert).toMatchObject({ cvssScore: 7.5, cvssSeverity: 'HIGH' })
    expect(result.documents[2].set).toMatchObject({ icsAdvisory: ['ICSA-26-005-01'] })

    // An out-of-range score, an unknown severity, blank distribution/headquarters, unparseable
    // dates, and an empty sector segment all degrade to omitted values instead of bad data.
    const [degenerate] = result.documents.slice(3)
    expect(degenerate?.set).toMatchObject({
      icsAdvisory: ['ICSA-26-006-01'],
      icsSectors: ['Critical Manufacturing'],
    })
    expect(degenerate?.set).not.toHaveProperty('icsDistribution')
    expect(degenerate?.set).not.toHaveProperty('icsHeadquarters')
    expect(degenerate?.setOnInsert).not.toHaveProperty('cvssScore')
    expect(degenerate?.setOnInsert).not.toHaveProperty('cvssSeverity')
    expect(degenerate?.setOnInsert).not.toHaveProperty('published')
    expect(degenerate?.setOnInsert).not.toHaveProperty('modified')
    // Row seven has no vendor, so it cannot identify a product and is dropped entirely.
    expect(result.documents.map(({ cve }) => cve)).not.toContain('CVE-2099-0211')
    // An in-range score is kept even when the severity label is not a CVSS level.
    expect(result.documents[4]?.setOnInsert).toMatchObject({ cvssScore: 7 })
    expect(result.documents[4]?.setOnInsert).not.toHaveProperty('cvssSeverity')

    // Advisory context is supplementary, so it never carries matchable version evidence.
    expect(result.documents[0].set).not.toHaveProperty('affected')

    // Row three carries only malformed CVE tokens and a non-numeric score, and row four is
    // truncated, so neither contributes a document.
    expect(result.documents.map(({ cve }) => cve)).not.toContain('CVE-2099-0203')
    const [header] = (await icsCsv()).split('\r\n')
    expect(parseIcsAdvisories(`${header}\r\n`).documents).toEqual([])
    expect(() => parseIcsAdvisories('Vendor,Product\nExample,Example\n')).toThrow('missing columns')
  })
})

describe('asset matching', () => {
  it.each([
    ['versionStartIncluding', '1.2.8', false],
    ['versionStartIncluding', 'V1.2.9', true],
    ['versionStartIncluding', '1.2.10', true],
    ['versionStartExcluding', '1.2.8', false],
    ['versionStartExcluding', 'V1.2.9', false],
    ['versionStartExcluding', '1.2.10', true],
    ['versionEndIncluding', '1.2.8', true],
    ['versionEndIncluding', 'V1.2.9', true],
    ['versionEndIncluding', '1.2.10', false],
    ['versionEndExcluding', '1.2.8', true],
    ['versionEndExcluding', 'V1.2.9', false],
    ['versionEndExcluding', '1.2.10', false],
  ] as const)(
    'evaluates %s at reported firmware %s (affected: %s)',
    (bound, firmwareVersion, affected) => {
      const matches = matchAssetVulnerabilities({ ...feedDocument, firmwareVersion }, [
        {
          cve: 'CVE-2099-0300',
          affected: [
            {
              part: 'a',
              vendor: 'siemens',
              product: 'simatic_s7-1500_firmware',
              version: '*',
              [bound]: '1.2.9',
            },
          ],
        },
      ])
      expect(matches.map(({ cve }) => cve)).toEqual(affected ? ['CVE-2099-0300'] : [])
      if (affected) expect(matches[0].version).toBe(firmwareVersion)
    },
  )

  it('retains the most specific affected product regardless of catalog ordering', () => {
    const broad = {
      part: 'a',
      vendor: 'siemens',
      product: 'simatic_s7-1500_cpu',
      version: '*',
    }
    const specific = { ...broad, product: 'simatic_s7-1500_firmware', version: '2.5' }
    for (const affected of [
      [broad, specific],
      [specific, broad],
    ]) {
      expect(
        matchAssetVulnerabilities({ ...feedDocument, model: 'SIMATIC S7-1500' }, [
          { cve: 'CVE-2099-0301', affected },
        ]),
      ).toMatchObject([
        {
          cve: 'CVE-2099-0301',
          matchedProduct: specific.product,
          constraint: '2.5',
          version: 'V2.5',
          versionEvidence: 'firmware version',
        },
      ])
    }
  })

  it('does not infer affected versions from enrichment-only or incomplete catalog entries', () => {
    const entry = {
      part: 'a',
      vendor: 'siemens',
      product: 'simatic_s7-1500_firmware',
      version: '*',
    }
    expect(
      matchAssetVulnerabilities(feedDocument, [
        { cve: 'CVE-2099-0302', knownExploited: true },
        { cve: 'CVE-2099-0303', affected: null },
        { cve: 'CVE-2099-0304', affected: [{ ...entry, vendor: '' }] },
        { cve: 'CVE-2099-0305', affected: [{ ...entry, product: '' }] },
        { cve: 'CVE-2099-0306', affected: [{ ...entry, version: '-' }] },
      ]),
    ).toEqual([])
  })

  it('counts only entries whose version constraints match', async () => {
    const candidates = parseNvdFeed(await nvdFeed()).map(({ cve, set }) => ({
      affected: set.affected as never,
      cve,
      cvssScore: set.cvssScore as number,
      cvssSeverity: set.cvssSeverity as string,
      knownExploited: false,
    }))

    const [match] = matchAssetVulnerabilities(feedDocument, candidates)
    expect(match).toMatchObject({
      constraint: '>= 1.0, < 2.9',
      cve: 'CVE-2099-0001',
      cvssSeverity: 'CRITICAL',
      matchedProduct: 'simatic_s7-1500_firmware',
      matchedVendor: 'siemens',
      version: 'V2.5',
      versionEvidence: 'firmware version',
    })
    expect(matchAssetVulnerabilities(feedDocument, candidates)).toHaveLength(1)

    // The excluded upper bound and the single affected release both stay out.
    expect(
      matchAssetVulnerabilities({ ...feedDocument, firmwareVersion: 'V2.9' }, candidates).map(
        ({ cve }) => cve,
      ),
    ).toEqual([])
    expect(
      matchAssetVulnerabilities({ ...feedDocument, firmwareVersion: '3.0' }, candidates).map(
        ({ cve }) => cve,
      ),
    ).toEqual(['CVE-2099-0002'])

    // Hardware CPEs use the hardware revision, not the firmware.
    expect(
      matchAssetVulnerabilities(
        { hardwareVersion: '1.0', model: 'SCALANCE X108', vendor: 'Siemens' },
        candidates,
      ).map(({ cve }) => cve),
    ).toEqual(['CVE-2099-0006'])

    // A different vendor never matches, and "all versions" needs a reported version.
    expect(
      matchAssetVulnerabilities(
        { firmwareVersion: '32.011', model: 'CompactLogix 5380', vendor: 'Rockwell Automation' },
        candidates,
      ).map(({ cve }) => cve),
    ).toEqual(['CVE-2099-0003'])
    expect(
      matchAssetVulnerabilities(
        { model: 'CompactLogix 5380', vendor: 'Rockwell Automation' },
        candidates,
      ),
    ).toEqual([])

    expect(
      matchAssetVulnerabilities(
        { model: '', operatingSystem: 'Windows 10 Pro 1607', vendor: 'Microsoft' },
        candidates,
      ).map(({ cve }) => cve),
    ).toEqual(['CVE-2099-0007'])

    // Without vendor or product evidence nothing can be confirmed.
    expect(matchAssetVulnerabilities({ vendor: 'Siemens AG' }, candidates)).toEqual([])
    expect(matchAssetVulnerabilities({ model: 'SIMATIC S7-1500' }, candidates)).toEqual([])
    expect(matchAssetVulnerabilities({}, candidates)).toEqual([])
    expect(matchAssetVulnerabilities(feedDocument, [])).toEqual([])
    expect(matchAssetVulnerabilities({ ...feedDocument, model: '???' }, candidates)).toEqual([])
  })

  it('matches a Siemens S7-1500 firmware CPE from the NVD', () => {
    expect(
      matchAssetVulnerabilities(
        {
          firmwareVersion: 'V2.8.0',
          model: 'SIMATIC S7-1500 CPU',
          vendor: 'Siemens AG',
        },
        [
          {
            affected: [
              {
                part: 'o',
                product: 's7-1500_cpu_firmware',
                vendor: 'siemens',
                version: '*',
                versionEndExcluding: '2.9.2',
              },
            ],
            cve: 'CVE-2020-15782',
            cvssScore: 9.8,
            cvssSeverity: 'CRITICAL',
            knownExploited: false,
          },
        ],
      ),
    ).toMatchObject([
      {
        cve: 'CVE-2020-15782',
        matchedProduct: 's7-1500_cpu_firmware',
        version: 'V2.8.0',
        versionEvidence: 'firmware version',
      },
    ])
  })

  it('keeps Siemens models, order numbers, OS fingerprints, and version domains separate', () => {
    const affected = [
      {
        part: 'o',
        vendor: 'siemens',
        product: 'scalance_sc636-2c_firmware',
        orderNumber: '6GK5636-2GS00-2AC2',
        version: '*',
        versionStartIncluding: '2.0',
        versionEndExcluding: '2.1.4',
      },
      {
        part: 'o',
        vendor: 'siemens',
        product: 'sinec_ins_firmware',
        version: '*',
        versionEndExcluding: '4.0',
      },
      {
        part: 'a',
        vendor: 'siemens',
        product: 'scalance_sc646-2c_firmware',
        version: '*',
        versionEndExcluding: '4.0',
      },
    ]
    const asset = {
      model: 'SCALANCE SC636-2C',
      orderNumber: '6GK5636-2GS00-2AC2',
      vendor: 'Siemens',
      firmwareVersion: 'V03.01.01',
      operatingSystem: 'Windows 10 Pro 1607',
      operatingSystemVendor: 'Microsoft',
      osAccuracy: 88,
    }
    expect(matchAssetVulnerabilities(asset, [{ cve: 'CVE-2021-3449', affected }])).toEqual([])
    expect(
      matchAssetVulnerabilities({ ...asset, firmwareVersion: 'V2.1.3' }, [
        { cve: 'CVE-2021-3449', affected },
      ]),
    ).toMatchObject([
      {
        matchedProduct: 'scalance_sc636-2c_firmware',
        versionEvidence: 'firmware version',
        confidence: 'supported',
      },
    ])
    expect(
      matchAssetVulnerabilities(
        {
          ...asset,
          firmwareVersion: 'V2.1.3',
          metadataMatch: { catalogRevision: 'imported', status: 'unmatched' },
        },
        [{ cve: 'CVE-2021-3449', affected }],
      ),
    ).toMatchObject([{ confidence: 'supported' }])
    const windows = { part: 'o', vendor: 'microsoft', product: 'windows_10', version: '1607' }
    expect(
      matchAssetVulnerabilities(asset, [{ cve: 'CVE-2099-0999', affected: [windows] }]),
    ).toMatchObject([{ confidence: 'potential', versionEvidence: 'operating system' }])
    expect(
      matchAssetVulnerabilities({ ...asset, operatingSystemVendor: null }, [
        { cve: 'CVE-2099-0999', affected: [windows] },
      ]),
    ).toMatchObject([
      {
        confidence: 'potential',
        reason: expect.stringContaining('vendor has not been established'),
      },
    ])
    expect(
      matchAssetVulnerabilities(
        {
          model: 'SIMATIC-PC',
          vendor: 'Siemens',
          osAccuracy: 80,
          operatingSystem: 'Windows-compatible NT 10.0 build 17763',
        },
        [
          {
            cve: 'CVE-2099-0999',
            affected: [
              {
                ...windows,
                version: '*',
                versionEndExcluding: '11.0',
              },
            ],
          },
        ],
      ),
    ).toMatchObject([{ confidence: 'potential', reason: expect.stringContaining('fingerprint') }])
    expect(
      matchAssetVulnerabilities(
        {
          model: 'SIMATIC-PC',
          vendor: 'Siemens',
          firmwareVersion: '1607',
          operatingSystem: 'Windows',
          operatingSystemVendor: 'Microsoft',
        },
        [
          {
            cve: 'CVE-2099-0999',
            affected: [
              {
                part: 'o',
                vendor: 'microsoft',
                product: 'windows',
                version: '1607',
              },
            ],
          },
        ],
      ),
    ).toEqual([])
    expect(
      matchAssetVulnerabilities({ ...asset, osAccuracy: null }, [
        { cve: 'CVE-2099-0999', affected: [windows] },
      ]),
    ).toMatchObject([{ confidence: 'supported', versionEvidence: 'operating system' }])
    expect(
      matchAssetVulnerabilities({ ...asset, operatingSystem: 'Windows 10 Pro 1607' }, [
        {
          cve: 'CVE-2099-0997',
          affected: [{ ...affected[0], version: '*', versionEndExcluding: '2.9' }],
        },
      ]),
    ).toEqual([])
    expect(
      matchAssetVulnerabilities(
        {
          ...asset,
          firmwareVersion: 'V2.1.3',
          metadataMatch: {
            catalogRevision: 'imported',
            status: 'matched',
            manufacturerIDs: ['siemens'],
            products: [{ id: 'one' }, { id: 'two' }],
          },
        },
        [{ cve: 'CVE-2021-3449', affected }],
      ),
    ).toMatchObject([{ confidence: 'potential' }])
  })

  it('orders matches by exploitation, then severity, then identifier', () => {
    const match = (cve: string, cvssScore?: null | number, knownExploited = false) => ({
      constraint: 'all versions',
      cve,
      cvssScore,
      cvssSeverity: null,
      knownExploited,
      matchedProduct: 'p',
      matchedVendor: 'v',
      version: '1.0',
      versionEvidence: 'firmware version',
    })
    expect(
      [
        match('CVE-2099-0002', 9.8),
        match('CVE-2099-0001', null),
        match('CVE-2099-0004', 5.0, true),
        match('CVE-2099-0003', 7.5),
      ]
        .sort(bySeverity)
        .map(({ cve }) => cve),
    ).toEqual(['CVE-2099-0004', 'CVE-2099-0002', 'CVE-2099-0003', 'CVE-2099-0001'])
    expect(
      [match('CVE-2099-0002', 7.0), match('CVE-2099-0001', 7.0)]
        .sort(bySeverity)
        .map(({ cve }) => cve),
    ).toEqual(['CVE-2099-0001', 'CVE-2099-0002'])
    expect(
      matchAssetVulnerabilities(
        { firmwareVersion: '2.5', model: 'SIMATIC S7-1500', vendor: 'Siemens' },
        [
          {
            affected: [
              {
                part: 'a',
                product: 'simaticx_s7x_1500x',
                vendor: 'siemens',
                version: '*',
              },
            ],
            cve: 'CVE-2099-0007',
          },
        ],
      ),
    ).toEqual([])
  })

  it('builds bounded candidate queries from product evidence', () => {
    expect(vulnerabilityCandidateQuery(feedDocument)).toEqual({
      or: [
        { products: { in: ['simatics71500cpu15163pndp'] } },
        { productTokens: { in: ['simatic', 's7', '1500', '1516'] } },
        { csafProducts: { in: ['simatics71500cpu15163pndp'] } },
        { csafProductTokens: { in: ['simatic', 's7', '1500', '1516'] } },
      ],
    })
    expect(vulnerabilityCandidateQuery({ vendor: 'Siemens' })).toBeUndefined()
    expect(vulnerabilityCandidateQuery({ model: 'AB' })).toEqual({
      or: [{ products: { in: ['ab'] } }, { csafProducts: { in: ['ab'] } }],
    })
    expect(vulnerabilityCandidateQuery({})).toBeUndefined()
  })
})

describe('downloadFeed', () => {
  it('verifies checksums, unpacks gzip, and rejects bad responses', async () => {
    const body = Buffer.from(JSON.stringify({ ok: true }))
    const gzipped = gzipSync(body)
    // NVD publishes the SHA-256 of the *uncompressed* payload, never of the `.gz` file.
    const sha256 = createHash('sha256').update(body).digest('hex')
    const compressedSha256 = createHash('sha256').update(gzipped).digest('hex')
    const server = createServer((request, response) => {
      if (request.url?.startsWith('/missing')) {
        response.writeHead(404).end()
        return
      }
      if (request.url === '/feed.json.gz') {
        response.writeHead(200, { 'content-encoding': 'identity' }).end(gzipped)
        return
      }
      response.writeHead(200).end(body)
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`

    try {
      expect((await readFeed(await downloadFeed(`${base}/feed.json`))).toString()).toBe(
        body.toString(),
      )
      expect(
        (
          await readFeed(await downloadFeed(`${base}/feed.json.gz`, { gzip: true, sha256 }))
        ).toString(),
      ).toBe(body.toString())
      await expect(
        downloadFeed(`${base}/feed.json.gz`, { gzip: true, sha256: 'deadbeef' }).then(readFeed),
      ).rejects.toThrow('SHA-256')
      // Hashing the compressed bytes instead is the bug this contract pins shut.
      expect(compressedSha256).not.toBe(sha256)
      await expect(
        downloadFeed(`${base}/feed.json.gz`, { gzip: true, sha256: compressedSha256 }).then(
          readFeed,
        ),
      ).rejects.toThrow('SHA-256')
      expect(
        (await readFeed(await downloadFeed(`${base}/feed.json.gz`, { gzip: true }))).toString(),
      ).toBe(body.toString())
      const warn = vi.fn()
      const logger = { warn } as unknown as Payload['logger']
      await expect(
        downloadFeed(`${base}/missing?token=do-not-log`, undefined, logger),
      ).rejects.toThrow('responded with 404')
      expect(warn).toHaveBeenCalledWith(
        expect.objectContaining({
          event: 'vulnerability-feed.request-failed',
          url: `${base}/missing`,
          status: 404,
        }),
      )
      expect(JSON.stringify(warn.mock.calls)).not.toContain('do-not-log')
    } finally {
      await new Promise((resolve) => server.close(resolve))
    }
  })

  it('reads buffered feeds, enforces limits, and recognizes missing offline files', async () => {
    const data = Buffer.alloc(64 * 1024 + 1, 1)
    expect(await readFeed(Buffer.alloc(0))).toHaveLength(0)
    expect(await readFeed(data)).toEqual(data)
    expect(await feedText(async () => Buffer.from('catalog'), '/catalog')).toBe('catalog')
    expect(feedUnavailable(Object.assign(new Error(), { code: MISSING_OFFLINE_FILE }))).toBe(true)
    expect(feedUnavailable(Object.assign(new Error(), { status: 404 }))).toBe(true)
    expect(feedUnavailable(new Error('network unavailable'))).toBe(false)
    await expect(readFeed(Buffer.from('oversized'), 4)).rejects.toThrow('byte limit')
  })

  it('redacts failed requests and logs errors while consuming response streams', async () => {
    const warn = vi.fn()
    const logger = { warn } as unknown as Payload['logger']
    const server = createServer((request, response) => {
      if (request.url === '/empty') {
        response.writeHead(204).end()
        return
      }
      if (request.url === '/stream') {
        response.writeHead(200, { 'content-length': '100' }).end('partial')
        return
      }
      response.writeHead(404).end()
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    try {
      await expect(
        downloadFeed('https://user:pass@example.com/feed?token=private', undefined, logger),
      ).rejects.toThrow('public HTTPS')
      expect(warn).toHaveBeenCalledWith(
        expect.objectContaining({
          event: 'vulnerability-feed.request-failed',
          url: 'https://example.com/feed',
        }),
      )
      expect(JSON.stringify(warn.mock.calls)).not.toContain('private')

      await expect(downloadFeed(`${base}/empty`, undefined, logger)).rejects.toThrow(
        'responded with 204',
      )

      await expect(
        readFeed(await downloadFeed(`${base}/stream`, undefined, logger)),
      ).rejects.toThrow()
      expect(warn).toHaveBeenLastCalledWith(
        expect.objectContaining({
          event: 'vulnerability-feed.request-failed',
          url: `${base}/stream`,
          status: 200,
        }),
      )
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    }
  })
})

describe('vulnerability catalog', () => {
  let payload: Payload
  let adminUser: TypedUser
  let plcClassID: string
  let siteID: string
  const assetIDs: string[] = []
  const extraSiteIDs: string[] = []
  const roleIDs: string[] = []
  const userIDs: string[] = []

  const downloadFixtures = async (url: string) => {
    if (url === CISA_KEV_URL) return Buffer.from(JSON.stringify(await kevCatalog()))
    if (url === CSAF_AGGREGATOR_URL) return Buffer.from(JSON.stringify(await csafAggregator()))
    if (url === ISIDATEN_CSAF_AGGREGATOR_URL)
      return Buffer.from(JSON.stringify(emptyCsafAggregator()))
    if (CISA_CSAF_FEED_URLS.includes(url as (typeof CISA_CSAF_FEED_URLS)[number])) {
      return Buffer.from(JSON.stringify(await csafRolie()))
    }
    if (url.endsWith('/provider-metadata.json')) {
      return Buffer.from(JSON.stringify(await csafProviderMetadata()))
    }
    if (url.endsWith('/feed.json')) return Buffer.from(JSON.stringify(await csafRolie()))
    if (url.endsWith('/example-2026-001.json')) {
      return Buffer.from(JSON.stringify(await csafDocument()))
    }
    if (url === ICS_ADVISORY_URL) return Buffer.from(await icsCsv())
    if (url.endsWith('nvdcve-2.0-2024.meta')) {
      return Buffer.from('lastModifiedDate:2026-09-10T03:00:00-04:00\nsha256:abc123\n')
    }
    if (url.endsWith('nvdcve-2.0-2024.json.gz')) return Buffer.from(JSON.stringify(await nvdFeed()))
    if (url.endsWith('.meta')) return Buffer.from('')
    throw new Error(`${url} is unavailable`)
  }

  beforeAll(async () => {
    payload = await getPayload({ config })
    const rawCollections = (
      payload.db as unknown as {
        collections: Record<string, { collection: { deleteMany: (filter: object) => unknown } }>
      }
    ).collections
    await rawCollections.vulnerabilities.collection.deleteMany({})
    await rawCollections['vulnerability-feeds'].collection.deleteMany({})

    const adminRole = await ensureAdminRole(payload)
    plcClassID = (await ensureAssetClass(payload, 'plc')).id
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Vulnerability site ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    siteID = site.id
    const user = await payload.create({
      collection: 'users',
      data: {
        email: `vulnerabilities-${randomUUID()}@example.test`,
        name: 'Vulnerability admin',
        password: randomUUID(),
        role: adminRole.id,
      },
    })
    adminUser = user as unknown as TypedUser
    userIDs.push(user.id)
  })

  afterAll(async () => {
    const rawCollections = (
      payload.db as unknown as {
        collections: Record<string, { collection: { deleteMany: (filter: object) => unknown } }>
      }
    ).collections
    // Other integration files share this database; leave no catalog behind.
    await rawCollections.vulnerabilities.collection.deleteMany({})
    await rawCollections['vulnerability-feeds'].collection.deleteMany({})
    for (const id of assetIDs) await payload.delete({ collection: 'assets', id })
    for (const id of userIDs) await payload.delete({ collection: 'users', id })
    for (const id of roleIDs) await payload.delete({ collection: 'user-roles', id })
    await payload.delete({ collection: 'sites', id: siteID })
    for (const id of extraSiteIDs) await payload.delete({ collection: 'sites', id })
  })

  const createAsset = async (data: Record<string, unknown>) => {
    const asset = await payload.create({
      collection: 'assets',
      data: {
        assetClass: plcClassID,
        macAddress: `02:${randomBytes(5).toString('hex').toUpperCase().match(/.{2}/g)?.join(':')}`,
        name: 'Vulnerability test PLC',
        site: siteID,
        ...data,
      } as never,
    })
    assetIDs.push(asset.id)
    return asset
  }

  it('leaves the count unevaluated until the catalog is loaded', async () => {
    expect(await catalogIsLoaded(payload)).toBe(false)
    const asset = await createAsset({ ...feedDocument, name: 'Uncounted PLC' })
    expect(asset.vulnerabilityCount ?? null).toBeNull()
    expect(asset.potentialVulnerabilityCount ?? null).toBeNull()
    expect(await findAssetVulnerabilities(payload, asset, { user: adminUser })).toEqual([])
  })

  it('upserts feed documents without touching unrelated fields', async () => {
    await upsertVulnerabilities(payload, [
      {
        cve: 'CVE-2099-0008',
        set: { description: 'KEV-only entry', knownExploited: true },
        setOnInsert: { productTokens: ['example'], products: ['exampleproduct'] },
      },
      {
        cve: 'CVE-2099-0099',
        set: { kevName: 'Removed KEV entry', knownExploited: true },
      },
    ])
    await upsertVulnerabilities(payload, [
      { cve: 'CVE-2099-0008', set: { description: 'Updated description' } },
    ])
    const stored = await payload.find({
      collection: 'vulnerabilities',
      overrideAccess: true,
      where: { cve: { equals: 'CVE-2099-0008' } },
    })
    expect(stored.docs[0]).toMatchObject({
      description: 'Updated description',
      knownExploited: true,
      products: ['exampleproduct'],
    })
    expect(stored.totalDocs).toBe(1)
  })

  it('synchronizes every feed, records state, and recounts assets', async () => {
    const logged = vi.spyOn(payload.logger, 'info').mockImplementation(() => undefined as never)
    const result = await syncVulnerabilityFeeds(payload, {
      download: downloadFixtures,
      force: true,
    })
    const messages = logged.mock.calls.map(([message]) => String(message))
    logged.mockRestore()

    // The job announces itself on the console when it starts pulling feeds and when the
    // downloads are done, so a long NVD import is never silent.
    expect(messages[0]).toBe(
      'Vulnerability catalog sync started: downloading CISA KEV, CSAF, ICS Advisory Project, and NVD feeds.',
    )
    expect(messages[1]).toBe('Vulnerability catalog sync finished downloading 15 documents.')

    expect(result).toMatchObject({ loaded: 15, skipped: false, updatedAssets: 1 })
    expect(result.documentCount).toBeGreaterThan(10)

    const feeds = await payload.find({
      collection: 'vulnerability-feeds',
      depth: 0,
      overrideAccess: true,
      sort: 'source',
    })
    expect(feeds.docs.map(({ source, status }) => ({ source, status }))).toEqual([
      { source: 'cisa-kev', status: 'ready' },
      { source: 'csaf', status: 'ready' },
      { source: 'ics-advisories', status: 'ready' },
      { source: 'nvd', status: 'ready' },
    ])
    expect(feeds.docs[0]).toMatchObject({ catalogVersion: '2026.09.10', documentCount: 2 })
    expect(feeds.docs[1]).toMatchObject({ documentCount: 1 })
    expect(feeds.docs[2]).toMatchObject({ documentCount: 5 })
    expect(feeds.docs[2].dateReleased).toBe('2026-09-11T00:00:00.000Z')
    expect(feeds.docs[3].state).toMatchObject({ 2024: { sha256: 'abc123' } })
    expect(feeds.docs[0].progress).toContain('Imported known_exploited_vulnerabilities.json')
    expect(feeds.docs[1].progress).toContain('example-2026-001.json')
    expect(feeds.docs[2].progress).toContain('Imported CISA_ICS_ADV_Master.csv')
    expect(feeds.docs[3].progress).toContain('Imported nvdcve-2.0-2024')
    expect(feeds.docs.every(({ progress }) => !progress?.toLowerCase().includes('download'))).toBe(
      true,
    )

    const merged = await payload.find({
      collection: 'vulnerabilities',
      overrideAccess: true,
      where: { cve: { equals: 'CVE-2099-0001' } },
    })
    expect(merged.docs[0]).toMatchObject({
      cvssSeverity: 'CRITICAL',
      knownExploited: true,
      kevProduct: 'SIMATIC S7-1500',
      productTokens: ['simatic', 's7', '1500'],
    })
    expect(merged.docs[0].kevDateAdded).toBe('2026-01-15T00:00:00.000Z')

    // ICS Advisory Project context enriches the NVD record without displacing any NVD value:
    // the advisory score of 6.0 stays out and the NVD CPE evidence is untouched.
    expect(merged.docs[0]).toMatchObject({
      affected: [
        {
          part: 'a',
          product: 'simatic_s7-1500_firmware',
          vendor: 'siemens',
          version: '*',
          versionEndExcluding: '2.9',
          versionStartIncluding: '1.0',
        },
      ],
      cvssScore: 9.8,
      icsAdvisory: ['ICSA-26-005-01'],
      icsHeadquarters: 'Germany',
      icsSectors: ['Critical Manufacturing'],
      status: 'Analyzed',
    })

    // An advisory-only CVE is stored for visibility but carries no matchable version evidence.
    const advisoryOnly = await payload.find({
      collection: 'vulnerabilities',
      overrideAccess: true,
      where: { cve: { equals: 'CVE-2099-0201' } },
    })
    expect(advisoryOnly.docs[0]).toMatchObject({
      cvssScore: 9.1,
      cvssSeverity: 'CRITICAL',
      icsAdvisory: ['ICSA-26-001-01', 'ICSMA-26-002-01'],
      icsSectors: ['Critical Manufacturing', 'Energy', 'Chemical'],
    })
    expect(advisoryOnly.docs[0].affected ?? []).toEqual([])
    // Even with reported version evidence an advisory-only CVE cannot be counted.
    expect(
      await findAssetVulnerabilities(
        payload,
        { firmwareVersion: '1.5', model: 'Example Controller', vendor: 'Example Vendor' },
        { user: adminUser },
      ),
    ).toEqual([])

    const csaf = await payload.find({
      collection: 'vulnerabilities',
      overrideAccess: true,
      where: { cve: { equals: 'CVE-2099-0100' } },
    })
    expect(csaf.docs[0]).toMatchObject({
      affected: [{ product: 'CSAF Test Controller', versionEndExcluding: '34.015' }],
      cvssSeverity: 'HIGH',
      status: 'CSAF',
    })

    const removedKev = await payload.find({
      collection: 'vulnerabilities',
      overrideAccess: true,
      where: { cve: { equals: 'CVE-2099-0099' } },
    })
    expect(removedKev.docs[0]).toMatchObject({ knownExploited: false })
    expect(removedKev.docs[0].kevName).toBeUndefined()

    const audit = await payload.find({
      collection: 'audit-logs',
      limit: 5,
      overrideAccess: true,
      where: { targetCollection: { equals: 'vulnerabilities' } },
    })
    expect(audit.docs[0]).toMatchObject({ action: 'custom', actorType: 'system' })
    expect(audit.docs[0].summary).toContain('vulnerabilities')

    // The recount refreshed the asset created before the catalog existed.
    expect(await catalogIsLoaded(payload)).toBe(true)
    const [asset] = (
      await payload.find({
        collection: 'assets',
        overrideAccess: true,
        where: { name: { equals: 'Uncounted PLC' } },
      })
    ).docs
    expect(asset.vulnerabilityCount).toBe(1)
    expect(asset.potentialVulnerabilityCount).toBe(1)
    expect(await recountAssetVulnerabilities(payload)).toBe(0)
  })

  it('retains independently matchable CSAF evidence for an NVD-owned CVE', async () => {
    const cve = 'CVE-2099-0700'
    const nvd = {
      affected: [
        { part: 'a', product: 'different_controller', vendor: 'Other Vendor', version: '1.0' },
      ],
      products: ['differentcontroller'],
      productTokens: ['different', 'controller'],
      status: 'Analyzed',
    }
    await upsertVulnerabilities(payload, [{ cve, set: nvd }])
    const csafDownload =
      (updated: string, overlap: boolean, excluded = false, partial = false, unavailable = false) =>
      async (url: string) => {
        if (partial && url === ISIDATEN_CSAF_AGGREGATOR_URL) return Buffer.from('{}')
        if (url.endsWith('/feed.json') || CISA_CSAF_FEED_URLS.includes(url as never)) {
          const feed = (await csafRolie()) as {
            feed: { updated: string; entry: { updated: string }[] }
          }
          feed.feed.updated = updated
          feed.feed.entry[0].updated = updated
          return Buffer.from(JSON.stringify(feed))
        }
        if (url.endsWith('/example-2026-001.json')) {
          if (unavailable)
            throw Object.assign(new Error('The indexed advisory is unavailable.'), { status: 404 })
          const document = (await csafDocument()) as {
            product_tree: { branches: { branches: { branches: object[] }[] }[] }
            vulnerabilities: {
              cve: string
              product_status: Record<string, string[]>
            }[]
          }
          if (overlap) document.vulnerabilities[0].cve = cve
          if (excluded) {
            document.product_tree.branches[0].branches[0].branches.push({
              category: 'product_version',
              name: '34.014',
              product: { product_id: 'CSAFPID-0002' },
            })
            document.vulnerabilities[0].product_status.known_not_affected = ['CSAFPID-0002']
          }
          return Buffer.from(JSON.stringify(document))
        }
        return downloadFixtures(url)
      }
    try {
      await syncVulnerabilityFeeds(payload, {
        source: 'csaf',
        force: true,
        download: csafDownload('2026-09-11T07:00:00Z', true),
      })
      const [stored] = (
        await payload.find({
          collection: 'vulnerabilities',
          overrideAccess: true,
          where: { cve: { equals: cve } },
        })
      ).docs
      expect(stored).toMatchObject({
        affected: nvd.affected,
        csafAffected: [{ product: 'CSAF Test Controller', versionEndExcluding: '34.015' }],
        csafProducts: ['csaftestcontroller'],
        status: 'Analyzed',
      })
      const asset = {
        vendor: 'CSAF Test Vendor',
        model: 'CSAF Test Controller',
        firmwareVersion: '34.014',
      }
      expect((await findAssetVulnerabilities(payload, asset))[0]).toMatchObject({
        cve,
        confidence: 'supported',
      })
      await upsertVulnerabilities(payload, [{ cve, set: nvd }])
      expect((await findAssetVulnerabilities(payload, asset))[0]?.cve).toBe(cve)
      await syncVulnerabilityFeeds(payload, {
        source: 'csaf',
        force: true,
        download: csafDownload('2026-09-11T07:30:00Z', true, true),
      })
      expect(await findAssetVulnerabilities(payload, asset)).toEqual([])
      expect((await findPotentialAssetVulnerabilities(payload, asset))[0]).toMatchObject({
        cve,
        reason: expect.stringContaining('conflicting affected'),
      })
      await syncVulnerabilityFeeds(payload, {
        source: 'csaf',
        force: true,
        download: csafDownload('2026-09-11T07:45:00Z', true, false, true),
      })
      expect((await findPotentialAssetVulnerabilities(payload, asset))[0]).toMatchObject({
        cve,
        reason: expect.stringContaining('conflicting affected'),
      })
      await syncVulnerabilityFeeds(payload, {
        source: 'csaf',
        force: true,
        download: csafDownload('2026-09-11T07:50:00Z', true, false, false, true),
      })
      expect((await findPotentialAssetVulnerabilities(payload, asset))[0]).toMatchObject({
        cve,
        reason: expect.stringContaining('conflicting affected'),
      })
      expect(
        (
          await payload.find({
            collection: 'vulnerability-feeds',
            overrideAccess: true,
            where: { source: { equals: 'csaf' } },
          })
        ).docs[0],
      ).toMatchObject({
        status: 'partial',
        error: expect.stringContaining('Unavailable files'),
      })
    } finally {
      await syncVulnerabilityFeeds(payload, {
        source: 'csaf',
        force: true,
        download: csafDownload('2026-09-11T08:00:00Z', false),
      })
      const restored = await payload.find({
        collection: 'vulnerabilities',
        overrideAccess: true,
        where: { cve: { equals: cve } },
      })
      expect(restored.docs[0].csafAffected).toBeUndefined()
      await payload.db.collections.vulnerabilities.collection.deleteMany({ cve })
    }
  })

  it('keeps KEV and ICS enrichment when a complete CSAF snapshot delists their CVEs', async () => {
    const cve = 'CVE-2099-0100'
    const icsCve = 'CVE-2099-0701'
    const csafCve = 'CVE-2099-0702'
    const affected = [
      { part: 'a', product: 'CSAF Test Controller', vendor: 'CSAF Test Vendor', version: '34.014' },
    ]
    const keys = searchKeys(affected)
    const withOverlap = async (url: string) => {
      if (url.endsWith('/example-2026-001.json')) {
        const document = (await csafDocument()) as { vulnerabilities: { cve: string }[] }
        document.vulnerabilities.push({ ...document.vulnerabilities[0], cve: icsCve })
        return Buffer.from(JSON.stringify(document))
      }
      return downloadFixtures(url)
    }
    const delisted = async (url: string) => {
      if (url.endsWith('/feed.json') || CISA_CSAF_FEED_URLS.includes(url as never)) {
        const feed = (await csafRolie()) as {
          feed: { updated: string; entry: object[] }
        }
        feed.feed.updated = '2099-09-11T08:30:00Z'
        feed.feed.entry = []
        return Buffer.from(JSON.stringify(feed))
      }
      return withOverlap(url)
    }
    try {
      const icsDocument = parseIcsAdvisories(
        (await icsCsv()).replaceAll('CVE-2099-0201', icsCve),
      ).documents.find((entry) => entry.cve === icsCve)!
      await upsertVulnerabilities(payload, [icsDocument])
      await syncVulnerabilityFeeds(payload, {
        source: 'csaf',
        force: true,
        download: withOverlap,
      })
      await upsertVulnerabilities(payload, [
        { cve, set: { knownExploited: true, kevName: 'KEV advisory' } },
        { cve: csafCve, set: { affected, status: 'CSAF', ...keys } },
      ])
      const beforeDelisting = (
        await payload.find({
          collection: 'vulnerabilities',
          overrideAccess: true,
          where: { cve: { equals: icsCve } },
        })
      ).docs[0]
      expect(beforeDelisting).toMatchObject({
        status: 'CSAF',
        affected: [{ product: 'CSAF Test Controller' }],
        icsAdvisory: ['ICSA-26-001-01', 'ICSMA-26-002-01'],
      })
      await syncVulnerabilityFeeds(payload, { source: 'csaf', force: true, download: delisted })
      for (const id of [cve, icsCve]) {
        const result = await payload.find({
          collection: 'vulnerabilities',
          overrideAccess: true,
          where: { cve: { equals: id } },
        })
        expect(result.docs[0]).toMatchObject({
          status: 'Enrichment only',
          affected: [],
          products: [],
        })
      }
      expect(
        (
          await payload.find({
            collection: 'vulnerabilities',
            overrideAccess: true,
            where: { cve: { equals: cve } },
          })
        ).docs[0].knownExploited,
      ).toBe(true)
      expect(
        (
          await payload.find({
            collection: 'vulnerabilities',
            overrideAccess: true,
            where: { cve: { equals: icsCve } },
          })
        ).docs[0],
      ).toMatchObject({
        icsAdvisory: ['ICSA-26-001-01', 'ICSMA-26-002-01'],
        description: beforeDelisting.description,
        cvssScore: beforeDelisting.cvssScore,
        references: beforeDelisting.references,
      })
      expect(
        (
          await payload.find({
            collection: 'vulnerabilities',
            overrideAccess: true,
            where: { cve: { equals: csafCve } },
          })
        ).totalDocs,
      ).toBe(0)
      await syncVulnerabilityFeeds(payload, {
        source: 'csaf',
        force: true,
        download: withOverlap,
      })
      expect(
        (
          await payload.find({
            collection: 'vulnerabilities',
            overrideAccess: true,
            where: { cve: { equals: cve } },
          })
        ).docs[0],
      ).toMatchObject({ status: 'CSAF', affected: [{ product: 'CSAF Test Controller' }] })
      await syncVulnerabilityFeeds(payload, { source: 'csaf', force: true, download: delisted })
      await syncVulnerabilityFeeds(payload, {
        source: 'cisa-kev',
        force: true,
        download: downloadFixtures,
      })
      expect(
        (
          await payload.find({
            collection: 'vulnerabilities',
            overrideAccess: true,
            where: { cve: { equals: cve } },
          })
        ).totalDocs,
      ).toBe(0)
      await syncVulnerabilityFeeds(payload, {
        source: 'ics-advisories',
        force: true,
        download: downloadFixtures,
      })
      expect(
        (
          await payload.find({
            collection: 'vulnerabilities',
            overrideAccess: true,
            where: { cve: { equals: icsCve } },
          })
        ).totalDocs,
      ).toBe(0)
    } finally {
      await payload.db.collections.vulnerabilities.collection.deleteMany({
        cve: { $in: [cve, icsCve, csafCve] },
      })
    }
  })

  it('keeps cached counts separate when version metadata contains field delimiters', async () => {
    const unaffected = { ...feedDocument, firmwareVersion: '3.0|9', hardwareVersion: '1.0' }
    const affected = { ...feedDocument, firmwareVersion: '3.0', hardwareVersion: '9|1.0' }
    // Establish the actual catalog answers before exercising a shared import request cache.
    expect(await countAssetVulnerabilities(payload, unaffected)).toBe(0)
    expect(await countAssetVulnerabilities(payload, affected)).toBe(1)
    for (const assets of [
      [unaffected, affected],
      [affected, unaffected],
    ]) {
      const req = await createLocalReq({ user: adminUser }, payload)
      for (const asset of assets) {
        expect(await countAssetVulnerabilities(payload, asset, { req })).toBe(
          asset === affected ? 1 : 0,
        )
      }
    }
  })

  it('matches across bounded candidate pages with the original access context', async () => {
    const documents = Array.from({ length: 205 }, (_, index) => ({
      cve: `CVE-2098-${10000 + index}`,
      set: {
        products: ['batchcontroller'],
        productTokens: ['batchcontroller'],
        affected: [
          { part: 'a', vendor: 'batchvendor', product: 'batchcontroller', version: '1.0' },
        ],
      },
    }))
    await upsertVulnerabilities(payload, documents)
    const req = await createLocalReq({ user: adminUser }, payload)
    const find = vi.spyOn(payload, 'find')
    try {
      const matches = await findAssetVulnerabilities(
        payload,
        {
          vendor: 'batchvendor',
          model: 'batchcontroller',
          firmwareVersion: '1.0',
        },
        { req },
      )
      expect(new Set(matches.map(({ cve }) => cve))).toEqual(
        new Set(documents.map(({ cve }) => cve)),
      )
      const calls = find.mock.calls.filter(([args]) => args.collection === 'vulnerabilities')
      expect(calls).toHaveLength(3)
      for (const [args] of calls) {
        expect(args).toMatchObject({ limit: 100, overrideAccess: false })
        expect(args.req).toBe(req)
      }
    } finally {
      find.mockRestore()
      await payload.delete({
        collection: 'vulnerabilities',
        where: { cve: { in: documents.map(({ cve }) => cve) } },
      })
    }
  })

  it('skips a fresh catalog and keeps the previous one on failure', async () => {
    const logged = vi.spyOn(payload.logger, 'info').mockImplementation(() => undefined as never)
    expect(await syncVulnerabilityFeeds(payload, { download: downloadFixtures })).toMatchObject({
      loaded: 0,
      skipped: true,
    })
    // A skipped run pulls nothing, so it stays quiet rather than pretending to be a sync.
    expect(logged.mock.calls).toHaveLength(0)

    const failing = await syncVulnerabilityFeeds(payload, {
      download: async (url) => {
        if (url === CISA_KEV_URL) throw new Error('mirror unreachable')
        if (url === CSAF_AGGREGATOR_URL) throw new Error('aggregator unreachable')
        if (url === ICS_ADVISORY_URL) throw new Error('advisory project unreachable')
        return downloadFixtures(url)
      },
      force: true,
    })
    expect(failing.loaded).toBe(1)
    expect(logged.mock.calls.map(([message]) => String(message))).toEqual([
      'Vulnerability catalog sync started: downloading CISA KEV, CSAF, ICS Advisory Project, and NVD feeds.',
      'Vulnerability catalog sync finished downloading 1 documents with 2 source failures.',
    ])
    logged.mockRestore()

    const feeds = await payload.find({
      collection: 'vulnerability-feeds',
      depth: 0,
      overrideAccess: true,
      sort: 'source',
    })
    expect(feeds.docs.map(({ status }) => status)).toEqual(['failed', 'partial', 'failed', 'ready'])
    expect(feeds.docs[0].error).toContain('mirror unreachable')
    expect(feeds.docs[1].error).toContain('Invalid files skipped')
    expect(feeds.docs[2].error).toContain('advisory project unreachable')
    // The previously stored catalog survives a failed refresh.
    expect(
      (
        await payload.find({
          collection: 'vulnerabilities',
          overrideAccess: true,
          where: { cve: { equals: 'CVE-2099-0001' } },
        })
      ).totalDocs,
    ).toBe(1)
    expect(
      (
        await payload.find({
          collection: 'vulnerabilities',
          overrideAccess: true,
          where: { cve: { equals: 'CVE-2099-0100' } },
        })
      ).totalDocs,
    ).toBe(1)
    // A failed advisory refresh leaves the previous ICS context in place.
    const preserved = await payload.find({
      collection: 'vulnerabilities',
      overrideAccess: true,
      where: { cve: { equals: 'CVE-2099-0201' } },
    })
    expect(preserved.docs[0]).toMatchObject({
      icsAdvisory: ['ICSA-26-001-01', 'ICSMA-26-002-01'],
    })
  })

  it('never runs two synchronizations at once', async () => {
    const [first, second] = await Promise.all([
      syncVulnerabilityFeeds(payload, { download: downloadFixtures, force: true }),
      syncVulnerabilityFeeds(payload, { download: downloadFixtures, force: true }),
    ])
    expect(first).toBe(second)
  })

  it('can make a source failure fatal after recording the failed source state', async () => {
    await expect(
      syncVulnerabilityFeeds(payload, {
        download: async (url) => {
          if (url === CISA_KEV_URL) throw new Error('KEV mirror unavailable')
          return downloadFixtures(url)
        },
        failOnSourceError: true,
        force: true,
      }),
    ).rejects.toMatchObject({ code: 'ECONNRESET' })

    const kev = await payload.find({
      collection: 'vulnerability-feeds',
      depth: 0,
      overrideAccess: true,
      where: { source: { equals: 'cisa-kev' } },
    })
    expect(kev.docs[0].status).toBe('failed')
    expect(kev.docs[0].error).toContain('KEV mirror unavailable')
  })

  it('resumes an interrupted NVD import instead of re-downloading every year', async () => {
    const nvdJson = Buffer.from(JSON.stringify(await nvdFeed()))
    // NVD publishes the digest of the uncompressed feed, exactly like the real `.meta` files.
    const sha256 = createHash('sha256').update(nvdJson).digest('hex')
    const requested: string[] = []
    // An injected `download` stands in for the whole download/verify/gunzip pipeline, so it
    // returns the decompressed body just like `downloadFixtures` does.
    const serve2023 = async (url: string) => {
      requested.push(url)
      if (url === `${NVD_FEED_BASE_URL}/nvdcve-2.0-2023.meta`) {
        return Buffer.from(`lastModifiedDate:2026-09-10T03:00:00-04:00\nsha256:${sha256}\n`)
      }
      if (url === `${NVD_FEED_BASE_URL}/nvdcve-2.0-2023.json.gz`) return nvdJson
      return downloadFixtures(url)
    }

    // Interrupt the run after the year loop, which is where a long initial import would die.
    const count = vi.spyOn(payload, 'count').mockRejectedValueOnce(new Error('interrupted'))
    await expect(
      syncVulnerabilityFeeds(payload, { download: serve2023, force: true }),
    ).rejects.toThrow('interrupted')
    count.mockRestore()

    expect(requested.filter((url) => url.endsWith('nvdcve-2.0-2023.json.gz'))).toHaveLength(1)
    const interruptedState = (
      await payload.find({
        collection: 'vulnerability-feeds',
        depth: 0,
        overrideAccess: true,
        where: { source: { equals: 'nvd' } },
      })
    ).docs[0]
    expect(interruptedState.state).toMatchObject({ 2023: { sha256 } })

    // The next run sees the stored digest and skips the year entirely.
    requested.length = 0
    const result = await syncVulnerabilityFeeds(payload, { download: serve2023, force: true })
    expect(requested.some((url) => url.endsWith('nvdcve-2.0-2023.json.gz'))).toBe(false)
    expect(result.skipped).toBe(false)
    expect(
      (
        await payload.find({
          collection: 'vulnerability-feeds',
          depth: 0,
          overrideAccess: true,
          where: { source: { equals: 'nvd' } },
        })
      ).docs[0].status,
    ).toBe('ready')
  })

  it('keeps counts current when asset metadata changes', async () => {
    expect(Assets.admin?.defaultColumns).toContain('potentialVulnerabilityCount')
    expect(
      Assets.fields.find(
        (field) => 'name' in field && field.name === 'potentialVulnerabilityCount',
      ),
    ).toMatchObject({ type: 'number', index: true, admin: { readOnly: true } })
    const asset = await createAsset({ ...feedDocument, name: 'Counted PLC' })
    expect(asset.vulnerabilityCount).toBe(1)
    expect(asset.potentialVulnerabilityCount).toBe(1)
    expect(asset.fieldProvenance).not.toHaveProperty('vulnerabilityCount')
    expect(asset.fieldProvenance).not.toHaveProperty('potentialVulnerabilityCount')
    expect(asset.fieldProvenance).toMatchObject({
      vendor: { quality: 'human', source: 'human' },
    })

    const upgraded = await payload.update({
      collection: 'assets',
      data: { firmwareVersion: 'V2.9' },
      id: asset.id,
    })
    expect(upgraded.vulnerabilityCount).toBe(0)
    expect(upgraded.potentialVulnerabilityCount).toBe(0)

    const replaced = await payload.update({
      collection: 'assets',
      data: { firmwareVersion: '3.0' },
      id: asset.id,
    })
    expect(replaced.vulnerabilityCount).toBe(1)
    expect(replaced.potentialVulnerabilityCount).toBe(1)

    const bare = await createAsset({ name: 'Bare PLC', vendor: 'Siemens AG' })
    expect(bare.vulnerabilityCount).toBe(0)
    expect(bare.potentialVulnerabilityCount).toBe(0)

    const hookArgs = {
      context: { vulnerabilityCountSync: true },
      data: { vulnerabilityCount: 42 },
      originalDoc: asset,
      req: { context: {}, payload },
    }
    expect(
      await (assignVulnerabilityCount as never as (args: never) => unknown)(hookArgs as never),
    ).toEqual({
      vulnerabilityCount: 42,
    })
    expect(assetFingerprint(asset)).toContain('Siemens AG')
    expect(
      await countAssetVulnerabilities(payload, asset, {
        req: { context: {}, payload } as never,
      }),
    ).toBe(1)
  })

  it('recounts pending decisions on existing assets and clears them after review', async () => {
    const asset = await createAsset({ ...feedDocument, name: 'Pending review PLC' })
    try {
      expect(asset.vulnerabilityCount).toBe(1)
      expect(asset.potentialVulnerabilityCount).toBe(1)
      const ObjectId = payload.db.connection.base.Types.ObjectId
      await payload.db.collections.assets.collection.updateOne(
        { _id: new ObjectId(asset.id) },
        { $set: { potentialVulnerabilityCount: 0 } },
      )
      await payload.db.migrate({
        migrations: migrations.filter(
          ({ name }) => name === '20261207_120000_pending_vulnerability_review_counts',
        ) as never,
      })
      const recounted = await payload.findByID({ collection: 'assets', id: asset.id })
      expect(recounted.vulnerabilityCount).toBe(1)
      expect(recounted.potentialVulnerabilityCount).toBe(1)

      await performVulnerabilityReview(
        asset.id,
        { action: 'confirm', cve: 'CVE-2099-0001', revision: 0 },
        await createLocalReq({ user: adminUser }, payload),
      )
      const confirmed = await payload.findByID({ collection: 'assets', id: asset.id })
      expect(confirmed.vulnerabilityCount).toBe(1)
      expect(confirmed.potentialVulnerabilityCount).toBe(0)
    } finally {
      await payload.delete({
        collection: 'asset-vulnerability-reviews',
        where: { asset: { equals: asset.id } },
      })
    }
  })

  it('recounts legacy NVD matches via the versioned migration', async () => {
    const asset = (
      await payload.find({ collection: 'assets', where: { name: { equals: 'Uncounted PLC' } } })
    ).docs[0]
    const raw = payload.db.collections.vulnerabilities.collection
    const stored = await payload.find({
      collection: 'vulnerabilities',
      where: { cve: { equals: 'CVE-2099-0001' } },
    })
    const original = stored.docs[0].affected as { simple?: boolean; [key: string]: unknown }[]
    let uncertainAssetID: string | undefined
    try {
      await raw.updateOne(
        { cve: 'CVE-2099-0001' },
        { $set: { affected: original.map(({ simple: _, ...entry }) => entry) } },
      )
      const ObjectId = payload.db.connection.base.Types.ObjectId
      await payload.db.collections.assets.collection.updateOne(
        { _id: new ObjectId(asset.id) },
        { $set: { vulnerabilityCount: 19 }, $unset: { potentialVulnerabilityCount: '' } },
      )
      await payload.db.migrate({
        migrations: migrations.filter(
          ({ name }) => name === '20261206_120000_vulnerability_applicability',
        ) as never,
      })
      const reloaded = await payload.findByID({ collection: 'assets', id: asset.id })
      expect(reloaded.vulnerabilityCount).toBe(0)
      expect(reloaded.potentialVulnerabilityCount).toBe(1)
      expect(await findPotentialAssetVulnerabilities(payload, reloaded)).toMatchObject([
        { cve: 'CVE-2099-0001', reason: expect.stringContaining('Reimport') },
      ])
      await payload.db.collections.assets.collection.updateOne(
        { _id: new ObjectId(asset.id) },
        { $unset: { potentialVulnerabilityCount: '' } },
      )
      await payload.db.migrate({
        migrations: migrations.filter(
          ({ name }) => name === '20261206_180000_potential_vulnerability_count',
        ) as never,
      })
      expect(
        (
          await payload.find({
            collection: 'assets',
            overrideAccess: false,
            user: adminUser,
            where: { potentialVulnerabilityCount: { greater_than: 0 } },
          })
        ).docs.map(({ id }) => id),
      ).toContain(asset.id)
      const req = await createLocalReq({ user: adminUser }, payload)
      req.context.vulnerabilityCatalogReady = false
      await performVulnerabilityReview(
        asset.id,
        { action: 'dismiss', cve: 'CVE-2099-0001', revision: 0 },
        req,
      )
      expect(await payload.findByID({ collection: 'assets', id: asset.id })).toMatchObject({
        vulnerabilityCount: 0,
        potentialVulnerabilityCount: 0,
      })

      const uncertain = await createAsset({ ...feedDocument, name: 'Uncertain review PLC' })
      uncertainAssetID = uncertain.id
      expect(uncertain).toMatchObject({ vulnerabilityCount: 0, potentialVulnerabilityCount: 1 })
      const confirmReq = await createLocalReq({ user: adminUser }, payload)
      confirmReq.context.vulnerabilityCatalogReady = false
      await performVulnerabilityReview(
        uncertain.id,
        { action: 'confirm', cve: 'CVE-2099-0001', revision: 0 },
        confirmReq,
      )
      expect(await payload.findByID({ collection: 'assets', id: uncertain.id })).toMatchObject({
        vulnerabilityCount: 1,
        potentialVulnerabilityCount: 0,
      })
    } finally {
      await payload.delete({
        collection: 'asset-vulnerability-reviews',
        where: { asset: { equals: asset.id } },
      })
      if (uncertainAssetID)
        await payload.delete({
          collection: 'asset-vulnerability-reviews',
          where: { asset: { equals: uncertainAssetID } },
        })
      await raw.updateOne({ cve: 'CVE-2099-0001' }, { $set: { affected: original } })
      await recountAssetVulnerabilities(payload)
    }
    expect(
      (await payload.findByID({ collection: 'assets', id: asset.id })).vulnerabilityCount,
    ).toBe(1)
    expect(
      (await payload.findByID({ collection: 'assets', id: asset.id })).potentialVulnerabilityCount,
    ).toBe(1)
  })

  it('recounts existing CSAF all-version matches without changing review decisions', async () => {
    const cve = 'CVE-2099-0888'
    let reviewID: string | undefined
    await upsertVulnerabilities(payload, [
      {
        cve,
        set: {
          affected: [
            {
              part: 'a',
              product: '1756-ENBT module',
              vendor: 'Rockwell Automation',
              version: 'vers:all/*',
            },
          ],
          products: ['1756enbtmodule'],
          productTokens: ['1756', 'enbt', 'module'],
          status: 'CSAF',
        },
      },
    ])
    try {
      const asset = await createAsset({
        name: 'CSAF all-version module',
        vendor: 'Rockwell Automation',
        model: '1756-ENBT module',
        firmwareVersion: '1.2',
      })
      expect(asset.vulnerabilityCount).toBe(1)
      const req = await createLocalReq({ user: adminUser }, payload)
      const review = await performVulnerabilityReview(
        asset.id,
        { action: 'confirm', cve, revision: 0 },
        req,
      )
      reviewID = review.id
      const ObjectId = payload.db.connection.base.Types.ObjectId
      await payload.db.collections.assets.collection.updateOne(
        { _id: new ObjectId(asset.id) },
        { $set: { vulnerabilityCount: 0 } },
      )
      await payload.db.migrate({
        migrations: migrations.filter(
          ({ name }) => name === '20261206_200000_csaf_all_versions',
        ) as never,
      })
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id })).vulnerabilityCount,
      ).toBe(1)
      expect(
        await payload.findByID({ collection: 'asset-vulnerability-reviews', id: review.id }),
      ).toMatchObject({ status: 'confirmed', revision: 1 })
    } finally {
      if (reviewID)
        await payload.delete({ collection: 'asset-vulnerability-reviews', id: reviewID })
      await payload.db.collections.vulnerabilities.collection.deleteMany({ cve })
      await recountAssetVulnerabilities(payload)
    }
  })

  it('keeps a human-confirmed review open when its automatic match becomes uncertain', async () => {
    const cve = 'CVE-2099-0911'
    const asset = await createAsset({
      model: 'SCALANCE SC636-2C',
      name: 'SC636 review PLC',
      orderNumber: '6GK5636-2GS00-2AC2',
      firmwareVersion: 'V2.1.3',
      vendor: 'Siemens',
    })
    await upsertVulnerabilities(payload, [
      {
        cve,
        set: {
          affected: [
            {
              part: 'o',
              vendor: 'siemens',
              product: 'scalance_sc636-2c_firmware',
              orderNumber: '6GK5636-2GS00-2AC2',
              version: '*',
              versionStartIncluding: '2.0',
              versionEndExcluding: '2.1.4',
            },
          ],
          products: ['scalancesc6362c', '6gk56362gs002ac2'],
          productTokens: ['scalance', 'sc636', '2c'],
          status: 'CSAF',
        },
      },
    ])
    try {
      expect(await countAssetVulnerabilities(payload, asset)).toBe(1)
      const req = await createLocalReq({ user: adminUser }, payload)
      await performVulnerabilityReview(asset.id, { action: 'confirm', cve, revision: 0 }, req)
      const upgraded = await payload.update({
        collection: 'assets',
        id: asset.id,
        data: { firmwareVersion: 'V03.01.01' },
      })
      expect(upgraded.vulnerabilityCount).toBe(1)
      const { findings, potential } = await loadAssetVulnerabilityReviews(payload, upgraded, {
        user: adminUser,
      })
      expect(findings).toMatchObject([
        { match: { cve }, status: 'confirmed', assessment: 'no-longer-matches' },
      ])
      expect(potential).toEqual([])
      expect(await findAssetVulnerabilities(payload, upgraded)).toEqual([])
    } finally {
      await payload.delete({
        collection: 'asset-vulnerability-reviews',
        where: { asset: { equals: asset.id } },
      })
      await payload.db.collections.vulnerabilities.collection.deleteMany({ cve })
    }
  })

  it('retains confirm, dismiss, resolve, and reopen decisions across a firmware update', async () => {
    const cves = ['CVE-2099-8101', 'CVE-2099-8102', 'CVE-2099-8103']
    await upsertVulnerabilities(
      payload,
      cves.map((cve, index) => ({
        cve,
        set: {
          affected: [
            {
              part: 'a',
              product: 'reviewline_controller_firmware',
              vendor: 'reviewvendor',
              version: '*',
              versionEndExcluding: '2.0',
            },
          ],
          cvssScore: 7 + index,
          cvssSeverity: 'HIGH',
          knownExploited: false,
          productTokens: ['reviewline', 'controller'],
          products: ['reviewlinecontrollerfirmware'],
        },
      })),
    )
    const asset = await createAsset({
      ...feedDocument,
      firmwareVersion: '1.0',
      model: 'ReviewLine Controller',
      name: 'Review flow PLC',
      vendor: 'Review Vendor',
    })
    const request = () => createLocalReq({ user: adminUser }, payload)
    const decideOn = async (assetID: string, cve: string, action: string, revision: number) =>
      performVulnerabilityReview(assetID, { action, cve, revision }, await request())
    const decide = (cve: string, action: string, revision: number) =>
      decideOn(asset.id, cve, action, revision)
    const decideWithoutCatalog = async (cve: string, action: string, revision: number) => {
      const req = await request()
      req.context.vulnerabilityCatalogReady = false
      return performVulnerabilityReview(asset.id, { action, cve, revision }, req)
    }
    let target: Awaited<ReturnType<typeof createAsset>> | undefined

    try {
      expect(asset.vulnerabilityCount).toBe(3)
      await expect(
        vulnerabilityReviewAction(
          await createLocalReq({ req: { json: async () => ({}) } }, payload),
        ),
      ).rejects.toMatchObject({ status: 401 })
      await expect(
        vulnerabilityReviewAction(
          await createLocalReq(
            { user: adminUser, req: { json: async () => Promise.reject(new Error('bad json')) } },
            payload,
          ),
        ),
      ).rejects.toMatchObject({ status: 400 })
      await expect(
        vulnerabilityReviewAction(
          await createLocalReq(
            {
              user: adminUser,
              req: {
                routeParams: { id: asset.id },
                json: async () => ({ action: 'dismiss', cve: cves[0], revision: 0, site: siteID }),
              },
            },
            payload,
          ),
        ),
      ).rejects.toMatchObject({ status: 400 })
      const dismissed = await vulnerabilityReviewAction(
        await createLocalReq(
          {
            user: adminUser,
            req: {
              routeParams: { id: asset.id },
              json: async () => ({ action: 'dismiss', cve: cves[0], revision: 0 }),
            },
          },
          payload,
        ),
      )
      expect(dismissed.status).toBe(200)
      expect((await decide(cves[0]!, 'dismiss', 0)).revision).toBe(1)
      await expect(decide(cves[0]!, 'confirm', 1)).rejects.toMatchObject({ status: 409 })
      await expect(decide(cves[0]!, 'resolve', 1)).rejects.toMatchObject({ status: 409 })
      await expect(decide(cves[0]!, 'reopen', 1)).rejects.toMatchObject({ status: 409 })
      await expect(decide(cves[1]!, 'dismiss', 1)).rejects.toMatchObject({ status: 409 })
      await expect(decide('CVE-2099-8998', 'confirm', 0)).rejects.toMatchObject({ status: 409 })
      await expect(decide(cves[1]!, 'unknown-action', 0)).rejects.toMatchObject({ status: 400 })
      await expect(decide('invalid-cve', 'confirm', 0)).rejects.toMatchObject({ status: 400 })
      await expect(decide(cves[1]!, 'confirm', '0' as never)).rejects.toMatchObject({
        status: 400,
      })
      await decide(cves[1]!, 'confirm', 0)
      await decideWithoutCatalog(cves[2]!, 'confirm', 0)
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id }))
          .potentialVulnerabilityCount,
      ).toBe(0)

      await (
        payload.db.collections.vulnerabilities.collection as unknown as {
          updateOne: (filter: object, update: object) => Promise<unknown>
        }
      ).updateOne({ cve: cves[1] }, { $set: { products: [], productTokens: [] } })
      const stillAssessed = await loadAssetVulnerabilityReviews(payload, asset, {
        user: adminUser,
      })
      expect(stillAssessed.findings).toContainEqual(
        expect.objectContaining({
          match: expect.objectContaining({ cve: cves[1] }),
          status: 'confirmed',
          assessment: 'matched',
        }),
      )
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id })).vulnerabilityCount,
      ).toBe(2)

      await (
        payload.db.collections.vulnerabilities.collection as unknown as {
          updateOne: (filter: object, update: object) => Promise<unknown>
        }
      ).updateOne(
        { cve: cves[1] },
        {
          $set: {
            products: ['reviewlinecontrollerfirmware'],
            productTokens: ['reviewline', 'controller'],
          },
        },
      )
      await decideWithoutCatalog(cves[1]!, 'resolve', 1)
      const resolvedAtCurrentVersion = await loadAssetVulnerabilityReviews(
        payload,
        await payload.findByID({ collection: 'assets', id: asset.id }),
        { user: adminUser },
      )
      expect(resolvedAtCurrentVersion.resolved.map(({ cve }) => cve)).toContain(cves[1])
      await payload.update({
        collection: 'assets',
        id: asset.id,
        data: { firmwareVersion: null },
      })
      const missingVersion = await loadAssetVulnerabilityReviews(
        payload,
        await payload.findByID({ collection: 'assets', id: asset.id }),
        { user: adminUser },
      )
      expect(missingVersion.findings).toMatchObject([
        {
          match: { cve: cves[2] },
          status: 'confirmed',
          assessment: 'unknown',
          assessmentMessage: 'A relevant version is not recorded for this asset.',
        },
      ])
      const upgraded = await payload.update({
        collection: 'assets',
        id: asset.id,
        data: { firmwareVersion: '2.0' },
      })
      expect(upgraded.vulnerabilityCount).toBe(1)

      const afterUpgrade = await loadAssetVulnerabilityReviews(payload, upgraded, {
        user: adminUser,
      })
      expect(afterUpgrade.findings).toMatchObject([
        { match: { cve: cves[2] }, status: 'confirmed', assessment: 'no-longer-matches' },
      ])
      expect(afterUpgrade.findings.some(({ match }) => match.cve === cves[0])).toBe(false)

      await decide(cves[2]!, 'resolve', 1)
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id })).vulnerabilityCount,
      ).toBe(0)
      const resolved = await loadAssetVulnerabilityReviews(payload, upgraded, { user: adminUser })
      expect(resolved.resolved.map(({ cve }) => cve).sort()).toEqual([cves[1], cves[2]])

      await decide(cves[1]!, 'reopen', 2)
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id })).vulnerabilityCount,
      ).toBe(1)
      const reopened = await decide(cves[1]!, 'reopen', 2)
      expect(reopened.revision).toBe(3)
      await expect(decide(cves[2]!, 'reopen', 0)).rejects.toMatchObject({ status: 409 })

      target = await createAsset({
        ...feedDocument,
        firmwareVersion: '1.0',
        model: 'ReviewLine Controller',
        name: 'Review merge target',
        vendor: 'Review Vendor',
      })
      await decideOn(target.id, cves[2]!, 'confirm', 0)
      await expect(
        performIdentityAction(
          asset.id,
          { action: 'merge', reason: 'Duplicate inventory record', target: target.id },
          await request(),
        ),
      ).rejects.toMatchObject({ status: 409 })

      const conflictingReview = await payload.find({
        collection: 'asset-vulnerability-reviews',
        depth: 0,
        limit: 1,
        overrideAccess: true,
        where: { and: [{ asset: { equals: target.id } }, { cve: { equals: cves[2] } }] },
      })
      await payload.delete({
        collection: 'asset-vulnerability-reviews',
        id: conflictingReview.docs[0]!.id,
        overrideAccess: true,
      })
      await performIdentityAction(
        asset.id,
        { action: 'merge', reason: 'Duplicate inventory record', target: target.id },
        await request(),
      )
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id })).vulnerabilityCount,
      ).toBe(0)
      expect(
        (await payload.findByID({ collection: 'assets', id: target.id })).vulnerabilityCount,
      ).toBe(1)
      const mergedReviews = await payload.find({
        collection: 'asset-vulnerability-reviews',
        depth: 0,
        limit: 10,
        overrideAccess: true,
        where: { asset: { equals: target.id } },
      })
      expect(mergedReviews.docs.map(({ cve }) => cve).sort()).toEqual([...cves].sort())
      await expect(decideOn(asset.id, cves[1]!, 'resolve', 3)).rejects.toMatchObject({
        status: 409,
      })

      const readerRole = await payload.create({
        collection: 'user-roles',
        data: {
          name: `Vulnerability reader ${randomUUID()}`,
          permissions: [{ access: 'read', site: siteID }],
        },
      })
      roleIDs.push(readerRole.id)
      const reader = await payload.create({
        collection: 'users',
        data: {
          email: `vulnerability-reader-${randomUUID()}@example.test`,
          password: randomUUID(),
          role: readerRole.id,
        },
      })
      userIDs.push(reader.id)
      const scopedReviews = await payload.find({
        collection: 'asset-vulnerability-reviews',
        overrideAccess: false,
        user: reader as unknown as TypedUser,
        where: { asset: { equals: target.id } },
      })
      expect(scopedReviews.totalDocs).toBe(3)
      await expect(
        performVulnerabilityReview(
          target.id,
          { action: 'resolve', cve: cves[1], revision: 1 },
          await createLocalReq({ user: reader as unknown as TypedUser }, payload),
        ),
      ).rejects.toMatchObject({ status: 403 })
      await expect(
        performVulnerabilityReview(
          target.id,
          { action: 'resolve', cve: cves[1], revision: 1 },
          await createLocalReq(
            { user: adminUser, context: { otterScannerID: 'scanner-1' } },
            payload,
          ),
        ),
      ).rejects.toMatchObject({ status: 403 })
      await expect(
        payload.create({
          collection: 'asset-vulnerability-reviews',
          data: {
            asset: target.id,
            cve: 'CVE-2099-8999',
            decidedAt: new Date().toISOString(),
            revision: 1,
            reviewerID: String(adminUser.id),
            site: siteID,
            status: 'confirmed',
          },
          overrideAccess: false,
          user: adminUser,
        }),
      ).rejects.toThrow()

      const transferSite = await payload.create({
        collection: 'sites',
        data: { name: `Review transfer ${randomUUID()}`, type: await siteTypeID(payload) },
      })
      extraSiteIDs.push(transferSite.id)
      await performIdentityAction(
        target.id,
        { action: 'transfer', reason: 'Site reassignment', site: transferSite.id },
        await request(),
      )
      const transferredReviews = await payload.find({
        collection: 'asset-vulnerability-reviews',
        depth: 0,
        limit: 10,
        overrideAccess: true,
        where: { asset: { equals: target.id } },
      })
      expect(transferredReviews.docs.map(({ site }) => site)).toEqual(
        Array(3).fill(transferSite.id),
      )
      await performIdentityAction(
        target.id,
        { action: 'transfer', reason: 'Return to original site', site: siteID },
        await request(),
      )
    } finally {
      await payload.delete({
        collection: 'asset-vulnerability-reviews',
        where: { asset: { in: [asset.id, ...(target ? [target.id] : [])] } },
        overrideAccess: true,
      })
      await (
        payload.db.collections.vulnerabilities.collection as unknown as {
          deleteMany: (where: object) => Promise<unknown>
        }
      ).deleteMany({ cve: { $in: cves } })
    }
  })

  it('scopes the catalog and its state through collection access', async () => {
    const anonymous = await payload.find({
      collection: 'vulnerability-feeds',
      overrideAccess: false,
      user: adminUser,
    })
    expect(anonymous.totalDocs).toBe(4)

    const operatorRole = await payload.create({
      collection: 'user-roles',
      data: {
        name: `Operator ${randomUUID()}`,
        permissions: [{ access: 'read', site: siteID }],
      },
    })
    roleIDs.push(operatorRole.id)
    const operator = await payload.create({
      collection: 'users',
      data: {
        email: `scoped-${randomUUID()}@example.test`,
        password: randomUUID(),
        role: operatorRole.id,
      },
    })
    userIDs.push(operator.id)
    const scoped = operator as unknown as TypedUser
    expect(
      (
        await payload.find({
          collection: 'vulnerability-feeds',
          disableErrors: true,
          overrideAccess: false,
          user: scoped,
        })
      ).totalDocs,
    ).toBe(0)
    expect(
      (
        await payload.find({
          collection: 'vulnerabilities',
          overrideAccess: false,
          user: scoped,
          where: { cve: { equals: 'CVE-2099-0001' } },
        })
      ).totalDocs,
    ).toBe(1)
  })

  it('renders the lookup view with its validation warning', async () => {
    const adminReq = await createLocalReq({ user: adminUser }, payload)
    const asset = (
      await payload.find({
        collection: 'assets',
        overrideAccess: true,
        where: { name: { equals: 'Counted PLC' } },
      })
    ).docs[0]
    const html = renderToStaticMarkup(
      await AssetVulnerabilitiesView({
        doc: asset,
        initPageResult: { req: adminReq },
        payload,
        routeSegments: ['collections', 'assets', asset.id, 'vulnerabilities'],
        searchParams: {},
        user: adminUser,
      } as never),
    )
    expect(html).toContain('unconfirmed until reviewed')
    expect(html).toContain('OTserver does not probe devices')
    expect(html).toContain('1 open vulnerability finding')
    expect(html).toContain('CVE-2099-0002')
    expect(html).toContain('firmware version')
    expect(html).toContain('satisfies')
    expect(html).toContain('cisa-kev')
    expect(html).toContain('ics-advisories')

    // CVE-2099-0001 carries ICS Advisory Project context, which the lookup view surfaces.
    const enriched = (
      await payload.find({
        collection: 'assets',
        overrideAccess: true,
        where: { name: { equals: 'Uncounted PLC' } },
      })
    ).docs[0]
    const enrichedHTML = renderToStaticMarkup(
      await AssetVulnerabilitiesView({
        doc: enriched,
        initPageResult: { req: adminReq },
        payload,
        routeSegments: ['collections', 'assets', enriched.id, 'vulnerabilities'],
        searchParams: {},
        user: adminUser,
      } as never),
    )
    expect(enrichedHTML).toContain('CVE-2099-0001')
    expect(enrichedHTML).toContain('CISA ICS advisory ICSA-26-005-01')
    expect(enrichedHTML).toContain('sectors: Critical Manufacturing')
    expect(enrichedHTML).toContain('vendor HQ: Germany')

    const bare = (
      await payload.find({
        collection: 'assets',
        overrideAccess: true,
        where: { name: { equals: 'Bare PLC' } },
      })
    ).docs[0]
    const empty = renderToStaticMarkup(
      await AssetVulnerabilitiesView({
        doc: bare,
        initPageResult: { req: adminReq },
        payload,
        routeSegments: ['collections', 'assets', bare.id, 'vulnerabilities'],
        searchParams: {},
        user: adminUser,
      } as never),
    )
    expect(empty).toContain('No open vulnerability findings')

    const anonymousReq = await createLocalReq({}, payload)
    const unauthenticated = renderToStaticMarkup(
      await AssetVulnerabilitiesView({
        doc: asset,
        initPageResult: { req: anonymousReq },
        payload,
        routeSegments: ['collections', 'assets', asset.id, 'vulnerabilities'],
        searchParams: { page: '9' },
      } as never),
    )
    expect(unauthenticated).toContain('unconfirmed until reviewed')
    expect(unauthenticated).not.toContain('CVE-2099-0002')
  })

  it('synchronizes fixture feeds and honors the deployment network opt-out', async () => {
    const nvdJson = Buffer.from(JSON.stringify(await nvdFeed()))
    const gzip = gzipSync(nvdJson)
    // Mirrors NVD's real contract: the published digest covers the uncompressed feed.
    const sha256 = createHash('sha256').update(nvdJson).digest('hex')
    const downloadMock = vi.fn(async (url: string) => {
      if (url === CISA_KEV_URL) return Buffer.from(JSON.stringify(await kevCatalog()))
      if (url === `${NVD_FEED_BASE_URL}/nvdcve-2.0-2024.meta`) {
        return Buffer.from(`lastModifiedDate:2026-09-10T03:00:00-04:00\nsha256:${sha256}\n`)
      }
      if (url === `${NVD_FEED_BASE_URL}/nvdcve-2.0-2024.json.gz`) return gzip
      if (url.startsWith(`${NVD_FEED_BASE_URL}/`) && url.endsWith('.meta'))
        throw Object.assign(new Error(`${url} responded with 404.`), { status: 404 })
      throw new Error(`${url} is unavailable`)
    })
    process.env['OTSERVER_VULNERABILITY_FEEDS'] = 'on'

    try {
      await syncVulnerabilityFeeds(payload, { download: downloadMock, force: true })
      await syncVulnerabilityFeeds(payload, { download: downloadMock, force: true })
      expect(downloadMock).toHaveBeenCalledWith(CISA_KEV_URL)
      expect(downloadMock.mock.calls.some(([url]) => url.endsWith('.json.gz'))).toBe(true)
    } finally {
      delete process.env['OTSERVER_VULNERABILITY_FEEDS']
    }

    const feeds = await payload.find({
      collection: 'vulnerability-feeds',
      depth: 0,
      overrideAccess: true,
      sort: 'source',
    })
    expect(feeds.docs.map(({ status }) => status)).toEqual([
      'ready',
      'partial',
      'failed',
      'partial',
    ])
    expect(feeds.docs[1].error).toContain('Invalid files skipped')
    expect(feeds.docs[3].error).toContain('responded with 404')

    process.env.OTSERVER_VULNERABILITY_FEEDS = 'off'
    const calls = downloadMock.mock.calls.length
    try {
      await initializeVulnerabilityFeeds(payload)
      expect(downloadMock).toHaveBeenCalledTimes(calls)
    } finally {
      delete process.env.OTSERVER_VULNERABILITY_FEEDS
    }
    expect(FIRST_NVD_YEAR).toBeLessThan(new Date().getUTCFullYear())
  })

  it('honors the automatic feed setting in scheduled and periodic checks', async () => {
    const previous = await payload.findGlobal({
      slug: 'application-settings',
      overrideAccess: true,
    })
    const timer = vi.spyOn(globalThis, 'setInterval').mockReturnValue({} as never)
    try {
      process.env.OTSERVER_VULNERABILITY_FEEDS = 'off'
      await expect(executeScheduledVulnerabilityFeedSync(payload)).resolves.toBeUndefined()

      process.env.OTSERVER_VULNERABILITY_FEEDS = 'on'
      await payload.updateGlobal({
        slug: 'application-settings',
        data: { vulnerabilityFeeds: { automaticUpdates: false, pullIntervalDays: 7 } },
        overrideAccess: true,
      })
      await expect(executeScheduledVulnerabilityFeedSync(payload)).resolves.toBeUndefined()
      await initializeVulnerabilityFeeds(payload)
      expect(timer).toHaveBeenCalledWith(expect.any(Function), 60_000)
      await new Promise((resolve) => setTimeout(resolve, 25))
    } finally {
      timer.mockRestore()
      await payload.updateGlobal({
        slug: 'application-settings',
        data: {
          vulnerabilityFeeds: previous.vulnerabilityFeeds ?? {
            automaticUpdates: true,
            pullIntervalDays: 7,
            customCsafFeeds: [],
          },
        },
        overrideAccess: true,
      })
      delete process.env.OTSERVER_VULNERABILITY_FEEDS
    }
  })
})
