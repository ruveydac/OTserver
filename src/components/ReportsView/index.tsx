import { DefaultTemplate } from '@payloadcms/next/templates'
import { Gutter } from '@payloadcms/ui'
import type { AdminViewServerProps } from 'payload'

import './index.scss'

const ReportsView = (props: AdminViewServerProps) => {
  const { payload, initPageResult } = props
  const api = payload.config.routes.api || '/api'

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
        <main className="reports">
          <h1>Reports</h1>
          <p>Downloads include assets in sites you can read. CSV files can be opened in Excel.</p>
          <section>
            <h2>Assets</h2>
            <p>One row per asset, including recorded fields and current network endpoints.</p>
            <a className="reports__download" href={`${api}/assets/export-csv`}>
              Export assets CSV
            </a>
          </section>
          <section>
            <h2>Potential vulnerability matches</h2>
            <p>
              One row per asset and CVE, including catalog details, matching evidence, and human
              review decisions. Unconfirmed matches are not verified device vulnerabilities.
            </p>
            <a className="reports__download" href={`${api}/assets/export-vulnerabilities-csv`}>
              Export vulnerabilities CSV
            </a>
          </section>
        </main>
      </Gutter>
    </DefaultTemplate>
  )
}

export default ReportsView
