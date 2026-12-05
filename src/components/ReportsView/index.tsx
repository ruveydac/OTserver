import { DefaultTemplate } from '@payloadcms/next/templates'
import { Gutter } from '@payloadcms/ui'
import type { AdminViewServerProps } from 'payload'
import ReportDownload from './ReportDownload'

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
          <header className="reports__header">
            <h1>Reports</h1>
            <p>
              Download CSV reports for sites you can read. Open the files in Excel or another
              spreadsheet.
            </p>
          </header>
          <section className="reports__report" aria-labelledby="report-assets">
            <div>
              <h2 id="report-assets">Assets</h2>
              <p>
                One row per physical asset, with all recorded fields, ownership, installed versions,
                custom fields, site paths, current endpoints, services, and module installations.
                Connected manufacturer and product details include published releases and lifecycle
                information when available.
              </p>
            </div>
            <ReportDownload href={`${api}/assets/export-csv`} filename="assets.csv">
              Export assets CSV
            </ReportDownload>
          </section>
          <section className="reports__report" aria-labelledby="report-vulnerabilities">
            <div>
              <h2 id="report-vulnerabilities">Potential vulnerability matches</h2>
              <p>
                One row per asset and CVE, with the full asset context, severity, affected-version
                evidence, advisory URLs, CISA required actions and due dates, and human review
                decisions. Includes confirmed, dismissed, and resolved findings; filter Open finding
                to plan work.
              </p>
              <p>
                Unconfirmed matches need human review. Published releases and affected-version
                boundaries do not establish a safe upgrade target. Follow the vendor advisory for
                the affected product.
              </p>
            </div>
            <ReportDownload
              href={`${api}/assets/export-vulnerabilities-csv`}
              filename="asset-vulnerabilities.csv"
            >
              Export vulnerabilities CSV
            </ReportDownload>
          </section>
          <section className="reports__report" aria-labelledby="report-management">
            <div>
              <h2 id="report-management">Vulnerability management summary</h2>
              <p>
                Open, confirmed, resolved, and dismissed finding counts across accessible assets.
                Groups are separated by CVE, matched product, and affected-version criteria.
                Unconfirmed counts depend on the available catalog. Shared criteria do not guarantee
                that the same fix applies to every system.
              </p>
            </div>
            <ReportDownload
              href={`${api}/assets/export-vulnerability-management-csv`}
              filename="vulnerability-management.csv"
            >
              Export management CSV
            </ReportDownload>
          </section>
          <section className="reports__report" aria-labelledby="report-vulnerability-audit">
            <div>
              <h2 id="report-vulnerability-audit">Vulnerability audit history</h2>
              <p>
                One row per recorded review decision or Change link action, including previous and
                new status, reviewer, timestamp, site at the time, and the audit record. Change plan
                history remains in the Change record.
              </p>
            </div>
            <ReportDownload
              href={`${api}/assets/export-vulnerability-audit-csv`}
              filename="vulnerability-audit.csv"
            >
              Export vulnerability audit CSV
            </ReportDownload>
          </section>
          <section className="reports__report" aria-labelledby="report-inventory">
            <div>
              <h2 id="report-inventory">CISA inventory</h2>
              <p>
                Active physical assets and manually maintained virtual systems, organized by CISA
                inventory fields. Includes mapped custom values, missing or conflicting fields, and
                inventory review evidence.
              </p>
            </div>
            <ReportDownload
              href={`${api}/assets/export-inventory-csv?includeVirtual=true`}
              filename="inventory-cisa.csv"
            >
              Export CISA inventory CSV
            </ReportDownload>
          </section>
          <p className="reports__note">
            Missing values stay empty. A file with only column headings means no records matched.
            Nested evidence and connected information use JSON cells. Reports reflect recorded data
            at export time; they do not verify device condition or remediation.
          </p>
        </main>
      </Gutter>
    </DefaultTemplate>
  )
}

export default ReportsView
