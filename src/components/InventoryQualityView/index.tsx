import { DefaultTemplate } from '@payloadcms/next/templates'
import { Button, Gutter, Link } from '@payloadcms/ui'
import type { AdminViewServerProps } from 'payload'

import { inventoryQualityRows, type InventoryQualityRow } from '@/application/inventoryQuality'
import { inventoryPriorityFields } from '@/domain/inventoryQuality'
import '@/styles/shared.scss'

const InventoryQualityView = async (props: AdminViewServerProps) => {
  const { payload, initPageResult } = props
  const user = initPageResult.req.user
  const admin = payload.config.routes.admin
  const sites = await payload.find({
    collection: 'sites',
    depth: 0,
    pagination: false,
    overrideAccess: false,
    user,
    sort: 'path',
  })
  const siteParam = props.searchParams?.site
  const siteID = Array.isArray(siteParam) ? siteParam[0] : siteParam
  const selected = sites.docs.find(({ id }) => id === siteID)
  const pageParam = props.searchParams?.page
  const requestedPage = Number(Array.isArray(pageParam) ? pageParam[0] : pageParam)
  const page = Number.isSafeInteger(requestedPage) && requestedPage > 0 ? requestedPage : 1
  const rows: { row: InventoryQualityRow; reviewStatus?: string }[] = []
  const unresolved = Object.fromEntries(
    inventoryPriorityFields.map(({ value }) => [value, 0]),
  ) as Record<(typeof inventoryPriorityFields)[number]['value'], number>
  let assets = 0
  let documented = 0
  let needingReview = 0
  let neverReviewed = 0
  let overdue = 0
  const today = new Date().toISOString().slice(0, 10)
  if (!siteID || selected) {
    for await (const row of inventoryQualityRows({
      payload,
      user,
      ...(selected ? { where: { site: { equals: selected.id } } } : {}),
    })) {
      assets++
      const reviewStatus = !row.asset.inventoryReviewedAt
        ? 'Inventory has not been reviewed'
        : row.asset.inventoryReviewDue && row.asset.inventoryReviewDue.slice(0, 10) < today
          ? 'Inventory review overdue'
          : undefined
      if (!row.asset.inventoryReviewedAt) neverReviewed++
      else if (reviewStatus) overdue++
      let incomplete = false
      for (const { value } of inventoryPriorityFields) {
        if (row.statuses[value] === 'recorded' || row.statuses[value] === 'not-applicable')
          documented++
        else {
          unresolved[value]++
          incomplete = true
        }
      }
      if (incomplete || reviewStatus || row.conflictingMappings.length) {
        if (needingReview >= (page - 1) * 50 && rows.length < 50) rows.push({ row, reviewStatus })
        needingReview++
      }
    }
  }
  const query = (next: number) =>
    `${admin}/inventory-quality?${new URLSearchParams({
      ...(selected ? { site: selected.id } : {}),
      page: String(next),
    })}`
  const exportParams = selected
    ? `?${new URLSearchParams({ 'where[site][equals]': selected.id })}`
    : ''
  return (
    <DefaultTemplate
      i18n={props.i18n}
      locale={props.locale}
      params={props.params}
      payload={payload}
      permissions={initPageResult.permissions}
      req={initPageResult.req}
      searchParams={props.searchParams}
      user={props.user}
      viewType={props.viewType}
      visibleEntities={initPageResult.visibleEntities}
    >
      <Gutter>
        <main className="table-view">
          <header className="table-view__header">
            <div>
              <h1>Inventory quality</h1>
              <p>
                High-priority CISA fields on accessible active assets and virtual systems. Recorded
                values and fields marked not applicable with a reason count as documented. This
                cannot identify undiscovered assets or verify that recorded values are correct.
                Disagreeing mapped custom values are listed even when a built-in value takes
                precedence.
              </p>
            </div>
          </header>
          <form action={`${admin}/inventory-quality`} method="get">
            <label htmlFor="inventory-quality-site">Site </label>
            <select id="inventory-quality-site" name="site" defaultValue={selected?.id || ''}>
              <option value="">All accessible sites</option>
              {sites.docs.map((site) => (
                <option key={site.id} value={site.id}>
                  {site.path || site.name}
                </option>
              ))}
            </select>{' '}
            <Button type="submit">Show inventory quality</Button>
          </form>
          {!siteID || selected ? (
            <p>
              <a
                href={`${payload.config.routes.api || '/api'}/assets/export-inventory-csv${exportParams}${exportParams ? '&' : '?'}includeVirtual=true`}
              >
                Export CISA inventory CSV
              </a>
            </p>
          ) : null}
          {siteID && !selected ? (
            <p role="alert">This site is not available to you.</p>
          ) : assets ? (
            <>
              <p>
                {Math.round((100 * documented) / (assets * inventoryPriorityFields.length))}% of
                high-priority fields documented across {assets} assets and virtual systems.{' '}
                {neverReviewed} {neverReviewed === 1 ? 'has' : 'have'} no recorded inventory review;{' '}
                {overdue} {overdue === 1 ? 'has' : 'have'} an overdue review. {needingReview} need
                attention for fields or review.
              </p>
              <div className="table-view__table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Field</th>
                      <th scope="col">Assets needing review</th>
                    </tr>
                  </thead>
                  <tbody>
                    {inventoryPriorityFields.map(({ value, label }) => (
                      <tr key={value}>
                        <th scope="row">{label}</th>
                        <td>{unresolved[value]}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <h2>Assets needing review</h2>
              {rows.length ? (
                <ul>
                  {rows.map(
                    ({ row: { asset, conflictingMappings, kind, statuses }, reviewStatus }) => (
                      <li key={`${kind}:${asset.id}`}>
                        <Link
                          href={`${admin}/collections/${kind === 'virtual' ? 'virtual-systems' : 'assets'}/${asset.id}`}
                        >
                          {asset.name}
                        </Link>
                        {': '}
                        {[
                          ...inventoryPriorityFields
                            .filter(
                              ({ value }) =>
                                statuses[value] === 'missing' || statuses[value] === 'conflict',
                            )
                            .map(({ value, label }) =>
                              statuses[value] === 'conflict' ? `${label} (conflicting)` : label,
                            ),
                          ...(reviewStatus ? [reviewStatus] : []),
                          ...(conflictingMappings.length
                            ? [
                                `Conflicting mapped custom values: ${conflictingMappings.join(', ')}`,
                              ]
                            : []),
                        ].join(', ')}
                      </li>
                    ),
                  )}
                </ul>
              ) : (
                <p>No assets on this page need review.</p>
              )}
              {page > 1 ? <Link href={query(page - 1)}>Previous page</Link> : null}
              {needingReview > page * 50 ? <Link href={query(page + 1)}>Next page</Link> : null}
            </>
          ) : (
            <p>No active assets in this scope.</p>
          )}
        </main>
      </Gutter>
    </DefaultTemplate>
  )
}

export default InventoryQualityView
