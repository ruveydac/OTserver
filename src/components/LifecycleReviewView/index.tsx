import { DefaultTemplate } from '@payloadcms/next/templates'
import { Gutter } from '@payloadcms/ui'
import type { AdminViewServerProps, Where } from 'payload'

import { getAuthorization } from '@/access/authorization'
import { inventoryQualityRows, type InventoryQualityRow } from '@/application/inventoryQuality'
import { inventoryPriorityFields } from '@/domain/inventoryQuality'
import { Assets } from '@/collections/Assets'
import ReviewForm from './ReviewForm'
import SitePicker from './SitePicker'
import './index.scss'

const LifecycleReviewView = async (props: AdminViewServerProps) => {
  const { payload, initPageResult } = props
  const req = initPageResult.req
  const admin = payload.config.routes.admin
  const sites = await payload.find({
    collection: 'sites',
    depth: 0,
    pagination: false,
    overrideAccess: false,
    req,
    sort: 'path',
  })
  const siteParam = props.searchParams?.site
  const siteID = Array.isArray(siteParam) ? siteParam[0] : siteParam
  const selected = sites.docs.find(({ id }) => id === siteID)
  const stepParam = props.searchParams?.step
  const requestedStep = Number(Array.isArray(stepParam) ? stepParam[0] : stepParam)
  const step = Number.isSafeInteger(requestedStep) && requestedStep > 0 ? requestedStep : 1
  let total = 0
  let current: InventoryQualityRow | undefined
  if (selected) {
    const physicalWhere: Where = {
      and: [
        { site: { equals: selected.id } },
        { lifecycle: { not_in: ['merged', 'replaced', 'retired'] } },
      ],
    }
    const virtualWhere: Where = {
      and: [{ site: { equals: selected.id } }, { lifecycle: { not_equals: 'retired' } }],
    }
    const [physical, virtual] = await Promise.all([
      payload.count({ collection: 'assets', where: physicalWhere, overrideAccess: false, req }),
      payload.count({
        collection: 'virtual-systems',
        where: virtualWhere,
        overrideAccess: false,
        req,
      }),
    ])
    total = physical.totalDocs + virtual.totalDocs
    if (step <= total) {
      const kind = step <= physical.totalDocs ? 'assets' : 'virtual-systems'
      const page = await payload.find({
        collection: kind,
        where: kind === 'assets' ? physicalWhere : virtualWhere,
        depth: 0,
        limit: 1,
        page: kind === 'assets' ? step : step - physical.totalDocs,
        overrideAccess: false,
        req,
        sort: 'id',
      })
      if (page.docs[0]) {
        for await (const row of inventoryQualityRows({
          payload,
          req,
          where: { and: [{ site: { equals: selected.id } }, { id: { equals: page.docs[0].id } }] },
          includeDetails: true,
          includeVirtual: kind === 'virtual-systems',
        })) {
          if (row.kind === (kind === 'assets' ? 'physical' : 'virtual')) {
            current = row
            break
          }
        }
      }
    }
  }
  const authorization = await getAuthorization(req)
  const canEdit = Boolean(
    selected &&
    (authorization.isAdmin || authorization.writableSiteIDs.includes(String(selected.id))),
  )
  const classes = current
    ? await payload.find({
        collection: 'asset-classes',
        depth: 0,
        pagination: false,
        overrideAccess: false,
        req,
        sort: 'name',
      })
    : undefined
  const criticalityGroup = current
    ? await payload.find({
        collection: 'tag-groups',
        depth: 0,
        limit: 1,
        overrideAccess: false,
        req,
        where: { systemKey: { equals: 'criticality' } },
      })
    : undefined
  const criticalityTags = criticalityGroup?.docs[0]
    ? await payload.find({
        collection: 'tags',
        depth: 0,
        pagination: false,
        overrideAccess: false,
        req,
        sort: 'name',
        where: {
          and: [{ group: { equals: criticalityGroup.docs[0].id } }, { manual: { equals: true } }],
        },
      })
    : undefined
  const siteAccounts = current
    ? await Promise.all(
        (['assets', 'virtual-systems'] as const).map((collection) =>
          payload.find({
            collection,
            depth: 0,
            pagination: false,
            overrideAccess: false,
            req,
            where: { site: { equals: selected!.id } },
            select: { deviceAccounts: true, protocols: true, supportedProtocols: true },
          }),
        ),
      )
    : []
  const accountOptions = [
    ...new Set(
      siteAccounts.flatMap(({ docs }) =>
        docs.flatMap(({ deviceAccounts }) =>
          (deviceAccounts || '')
            .split(/\r?\n|,/)
            .map((value) => value.trim())
            .filter(Boolean),
        ),
      ),
    ),
  ]
    .sort()
    .map((value) => ({ value, label: value }))
  const siteProtocols = [
    ...new Set(
      siteAccounts.flatMap(({ docs }) =>
        docs.flatMap(({ protocols, supportedProtocols }) => [
          ...(protocols || []),
          ...(supportedProtocols || '')
            .split('\n')
            .map((value) => value.trim())
            .filter(Boolean),
        ]),
      ),
    ),
  ].map((value) => ({ value, label: value }))
  const url = (index: number) =>
    `${admin}/lifecycle-review?${new URLSearchParams({ site: selected!.id, step: String(index) })}`

  return (
    <DefaultTemplate
      i18n={props.i18n}
      locale={props.locale}
      params={props.params}
      payload={payload}
      permissions={initPageResult.permissions}
      req={req}
      searchParams={props.searchParams}
      user={props.user}
      viewType={props.viewType}
      visibleEntities={initPageResult.visibleEntities}
    >
      <Gutter>
        <main className="lifecycle-review">
          <header className="lifecycle-review__header">
            <h1>Lifecycle review</h1>
            <p>
              Check the inventory for one site. Update the record and note the evidence you used.
            </p>
          </header>
          <SitePicker
            action={`${admin}/lifecycle-review`}
            selected={selected?.id}
            sites={sites.docs.map(({ id, name, path }) => ({
              value: String(id),
              label: path || name,
            }))}
          />
          <p className="lifecycle-review__scope">
            Reviews cover only records assigned to this exact site, not its child sites.
          </p>
          {siteID && !selected ? (
            <p role="alert">This site is not available to you.</p>
          ) : !selected ? (
            <div className="lifecycle-review__empty">
              <h2>Ready to review a site?</h2>
              <p>
                {sites.docs.length
                  ? 'Select a site to see its active physical assets and virtual systems.'
                  : 'No sites are available to your account.'}
              </p>
            </div>
          ) : !total ? (
            <div className="lifecycle-review__empty">
              <h2>No records to review</h2>
              <p>No active assets or virtual systems in this site.</p>
            </div>
          ) : current ? (
            <ReviewForm
              key={`${current.kind}:${current.asset.id}:${current.asset.updatedAt}`}
              admin={admin}
              api={payload.config.routes.api || '/api'}
              canEdit={canEdit}
              canCreateRules={authorization.isAdmin}
              accountOptions={accountOptions}
              reviewer={req.user?.collection === 'users' ? req.user.name || req.user.email : ''}
              classes={
                classes?.docs.map(({ id, name, legacyKey }) => ({
                  value: String(id),
                  label: name,
                  isOther: legacyKey === 'other',
                })) || []
              }
              criticalityTags={
                criticalityTags?.docs.map(({ id, name }) => ({ value: String(id), label: name })) ||
                []
              }
              current={{
                ...current,
                asset: current.asset,
              }}
              fields={inventoryPriorityFields.map(({ value, label }) => ({ value, label }))}
              next={step < total ? url(step + 1) : undefined}
              previous={step > 1 ? url(step - 1) : undefined}
              position={step}
              protocolSuggestions={siteProtocols}
              protocolOptions={(() => {
                const field = Assets.fields.find(
                  (item) => 'name' in item && item.name === 'protocols',
                )
                return field && 'options' in field
                  ? field.options.map((option) =>
                      typeof option === 'string'
                        ? { value: option, label: option }
                        : { value: String(option.value), label: String(option.label) },
                    )
                  : []
              })()}
              qualityURL={`${admin}/inventory-quality?site=${encodeURIComponent(selected.id)}`}
              total={total}
            />
          ) : (
            <p role="alert">
              That review step is no longer available. <a href={url(1)}>Start again</a>.
            </p>
          )}
          <details className="lifecycle-review__help">
            <summary>About this review</summary>
            <p>
              Check each record against site documentation or a walkdown and record your evidence.
              This checklist follows{' '}
              <a
                href="https://www.cisa.gov/resources-tools/resources/foundations-ot-cybersecurity-asset-inventory-guidance-owners-and-operators"
                target="_blank"
                rel="noreferrer"
              >
                CISA&apos;s OT asset inventory guidance
              </a>
              . It cannot find undiscovered assets or confirm that recorded values are correct.
            </p>
          </details>
        </main>
      </Gutter>
    </DefaultTemplate>
  )
}

export default LifecycleReviewView
