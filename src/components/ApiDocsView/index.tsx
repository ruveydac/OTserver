import { DefaultTemplate } from '@payloadcms/next/templates'
import { Gutter, Link } from '@payloadcms/ui'
import { redirect } from 'next/navigation'
import type { AdminViewServerProps } from 'payload'

import { getAuthorization } from '@/access/authorization'
import { getApiDocument } from '@/apiDocs/openapi'

import './index.scss'

const ApiDocsView = async (props: AdminViewServerProps) => {
  const { payload, initPageResult } = props
  if (!initPageResult.req.user || 'otterScannerID' in initPageResult.req.user)
    redirect(`${payload.config.routes.admin}/login`)

  const isAdmin = await getAuthorization(initPageResult.req)
    .then((authorization) => authorization.isAdmin)
    .catch(() => false)
  const document = await getApiDocument(payload, isAdmin)
  const operations = Object.entries(document.paths || {}).flatMap(([path, methods]) =>
    Object.entries(methods || {})
      .filter(([method]) => ['get', 'post', 'patch', 'put', 'delete'].includes(method))
      .map(([method, operation]) => ({
        method: method.toUpperCase(),
        path,
        operation,
        summary:
          operation &&
          typeof operation === 'object' &&
          'summary' in operation &&
          typeof operation.summary === 'string'
            ? operation.summary
            : undefined,
      })),
  )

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
        <main className="api-docs">
          <h1>API documentation</h1>
          <p>
            OTserver provides a REST API at <code>/api</code>. Administrators receive the full
            reference: every route in the application, including administrator maintenance and the
            Otter scanner controller. Other signed-in users receive the inventory routes for their
            collections, self-service authentication, and the health probes; access-control and
            configuration collections stay hidden. Requests use the same site permissions as the
            application. A role with read-only access cannot write, and imports belong to one exact
            site.
          </p>
          <h2>Authenticate</h2>
          <p>
            Log in with your OTserver account to receive a short-lived token. Send it as a{' '}
            <code>JWT</code> authorization header. Use HTTPS outside localhost. Do not put tokens in
            URLs or share them.
          </p>
          <pre>{`curl -X POST "$OTSERVER_URL/api/users/login" \\
  -H 'Content-Type: application/json' \\
  -d '{"email":"user@example.com","password":"YOUR_PASSWORD"}'

curl "$OTSERVER_URL/api/assets?limit=10&page=1" \\
  -H "Authorization: JWT $TOKEN"`}</pre>
          <p>
            If an administrator has provisioned a user API key, use{' '}
            <code>Authorization: users API-Key &lt;key&gt;</code> instead. Keys are not available
            from the user profile screen. Keep credentials out of shell history and logs.
          </p>
          <h2>Find assets</h2>
          <p>
            List results are paginated. Use Payload REST query parameters such as{' '}
            <code>where[site][equals]</code>, <code>page</code>, <code>limit</code>, and{' '}
            <code>depth</code>. Site filters narrow results; they never grant access.
          </p>
          <pre>{`curl -G "$OTSERVER_URL/api/assets" \\
  -H "Authorization: JWT $TOKEN" \\
  --data-urlencode 'where[site][equals]=SITE_ID' \\
  --data-urlencode 'limit=10' \\
  --data-urlencode 'page=1'`}</pre>
          <h2>Asset vulnerabilities</h2>
          <p>
            Read open findings and resolved history for an asset and its active installed modules.
            Each finding includes its CVE, matched version evidence, and review status. Dismissed
            findings are excluded. The asset must be in a site you can read; this is passive catalog
            evidence, not a device test.
          </p>
          <pre>{`curl "$OTSERVER_URL/api/assets/ASSET_ID/vulnerabilities" \\
  -H "Authorization: JWT $TOKEN"`}</pre>
          <h2>Custom actions and exports</h2>
          <p>
            Collections expose additional actions beyond CRUD, for example{' '}
            <code>POST /api/assets/bulk-tags</code>, <code>POST /api/assets/ID/identity</code>,{' '}
            <code>POST /api/assets/ID/vulnerability-review</code>,{' '}
            <code>POST /api/asset-imports/ID/retry</code>, and the CSV exports under{' '}
            <code>/api/assets/export-*.csv</code>. Each action enforces its own site scope,
            optimistic revision checks, and audit rules; see the operation descriptions below.
          </p>
          {isAdmin && (
            <>
              <h2>Otter scanner API</h2>
              <p>
                Scanners talk to <code>/api/otter/v1/*</code> with a machine credential (
                <code>Authorization: Otter &lt;token&gt;</code>), accepted only on that prefix and
                on <code>/api/asset-imports*</code> and bound to one exact site. Enrollment uses a
                single-use token in the request body of <code>POST /api/otter/v1/enroll</code>;
                polling assigns at most one run, update, cancellation, or passive policy under a
                30-minute lease. The same prefix also serves signed-in Otter Config users in the
                browser (for example <code>GET /api/otter/v1/overview</code> and profile credential
                state, which never returns secret values). The passive-discovery payload contract is
                specified in <code>otter_management.md</code> in the repository. Note:{' '}
                <code>POST /api/otter/v1/runs/ID/cancel</code> exists but no current UI or scanner
                client calls it; cancellation reaches scanners through polling.
              </p>
            </>
          )}
          <h2>MCP</h2>
          <p>
            <code>POST /api/mcp</code> is the Model Context Protocol transport. It is off unless an
            administrator enables it in Application settings, and requires a per-key{' '}
            <code>Authorization: Bearer &lt;key&gt;</code> acting as the key owner user. Read tools
            are allowed on new keys by default; write tools require separate per-key opt-in and the
            owner current permissions. MCP keys are not REST credentials.
          </p>
          {isAdmin && (
            <>
              <h2>Administrator maintenance</h2>
              <p>
                Feed and release maintenance lives on the fenced maintenance queue: read{' '}
                <code>GET /api/operations</code> for worker diagnostics, and use{' '}
                <code>/api/vulnerability-feeds/*</code>, <code>/api/otter-releases/*</code>, and{' '}
                <code>POST /api/device-catalog/import</code> for feed updates, offline imports,
                release sync, and catalog imports. All of these require administrator access. The
                framework job routes <code>/api/payload-jobs/run</code> and{' '}
                <code>/api/payload-jobs/handle-schedules</code> always reject requests; jobs are
                queued in-process only.
              </p>
            </>
          )}
          <h2>Health probes</h2>
          <p>
            <code>GET /health/live</code> (outside <code>/api</code>) proves the process is up
            without touching the database. <code>GET /api/health/ready</code> checks database
            reachability and answers 503 when unavailable.
          </p>
          <h2>Create an asset</h2>
          <p>
            A write-enabled role can create an asset in a writable site. Select an existing asset
            class; neither the site nor the class is inferred from the name. This request creates a
            new document each time it is sent.
          </p>
          <pre>{`curl -X POST "$OTSERVER_URL/api/assets" \\
  -H "Authorization: JWT $TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{"name":"PLC 1","site":"SITE_ID","assetClass":"CLASS_ID"}'`}</pre>
          <h2>Endpoint reference</h2>
          <p>
            This reference is generated from OTserver&apos;s Payload configuration. Administrators
            receive every route: all collections and the application-settings global (including auth
            operations such as <code>POST /api/users/login</code>), custom actions, administrator
            maintenance, the Otter scanner controller, MCP, and health probes. Other signed-in users
            receive only the inventory collections, self-service authentication, and health probes.
            An endpoint in this list is not a grant of permission; the server checks your current
            principal (user token or API key, Otter machine credential, MCP key, or enrollment
            token) and current role on every request, and restricted routes reject other principals.
            Generated schemas describe field shapes, not field-level write access or validation
            performed by OTserver, and credential-bearing fields are removed from the schemas.
          </p>
          <p>
            Payload framework routes that the generator does not expand per collection are:
            per-collection <code>POST /api/&lt;slug&gt;/access</code> document-access checks,
            <code>GET /api/&lt;slug&gt;/count</code> (listed per collection below), and
            <code>GET /api/&lt;slug&gt;/file/&lt;filename&gt;</code> for the three upload
            collections. Version restore routes are registered by Payload but inert: no collection
            enables versions, so no version documents are stored. Duplicate and bulk routes follow
            each collection configuration. There is no GraphQL endpoint, and the OpenAPI
            plugin&apos;s own <code>/api/openapi.json</code> and <code>/api/docs</code> endpoints
            are not exposed; this document is served only at <code>/api-docs/openapi.json</code> to
            signed-in users.
          </p>
          <p>
            <Link href="/api-docs/openapi.json">Download OpenAPI JSON</Link> for request fields,
            response schemas, and query parameters.
          </p>
          {operations.length ? (
            <div className="api-docs__operations">
              {operations.map(({ method, path, operation, summary }) => (
                <details className="api-docs__operation" key={`${method} ${path}`}>
                  <summary>
                    <strong>{method}</strong> <code>{path}</code>
                    {summary && <span>{summary}</span>}
                  </summary>
                  <pre>{JSON.stringify(operation, null, 2)}</pre>
                </details>
              ))}
            </div>
          ) : (
            <p>No endpoints are available in this reference.</p>
          )}
        </main>
      </Gutter>
    </DefaultTemplate>
  )
}

export default ApiDocsView
