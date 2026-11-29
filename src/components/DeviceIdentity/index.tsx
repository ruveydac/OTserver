import Link from 'next/link'
import { createLocalReq, type Payload, type TypedUser } from 'payload'
import type { Asset } from '@/payload-types'
import { getAuthorization } from '@/access/authorization'
import { idOf } from '@/identity/access'
import { formatDateTime } from '@/components/labels'
import IdentityActions from './Actions'
import './index.scss'

type IdentityView = 'all' | 'hardware' | 'network'

const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const array = (value: unknown): unknown[] => (Array.isArray(value) ? value : [])

export default async function DeviceIdentity({
  asset,
  payload,
  user,
  view = 'all',
}: {
  asset: Asset
  payload: Payload
  user: TypedUser
  view?: IdentityView
}) {
  const admin = payload.config.routes.admin
  const site = idOf(asset.site)
  const showNetwork = view === 'all' || view === 'network'
  const showHardware = view === 'all' || view === 'hardware'
  const authorization = showHardware
    ? await getAuthorization(await createLocalReq({ user }, payload))
    : undefined
  const writable = Boolean(
    showHardware &&
    authorization &&
    (authorization.isAdmin || authorization.writableSiteIDs.includes(site)),
  )
  const isAdmin = authorization?.isAdmin ?? false
  const writableSiteIDs = authorization?.writableSiteIDs ?? []
  const emptyPage = { docs: [], hasNextPage: false }
  const [endpoints, services, identifiers, installations, cases, targets, sites] =
    await Promise.all([
      showNetwork || writable
        ? payload.find({
            collection: 'network-endpoints',
            limit: 200,
            where: { asset: { equals: asset.id } },
            depth: 1,
            overrideAccess: false,
            user,
          })
        : Promise.resolve(emptyPage as never),
      showNetwork
        ? payload.find({
            collection: 'service-bindings',
            limit: 200,
            where: { asset: { equals: asset.id } },
            depth: 0,
            overrideAccess: false,
            user,
          })
        : Promise.resolve(emptyPage as never),
      showHardware
        ? payload.find({
            collection: 'asset-identifiers',
            limit: 200,
            where: { asset: { equals: asset.id } },
            depth: 0,
            overrideAccess: false,
            user,
          })
        : Promise.resolve(emptyPage as never),
      showHardware
        ? payload.find({
            collection: 'asset-installations',
            limit: 200,
            where: { or: [{ parent: { equals: asset.id } }, { module: { equals: asset.id } }] },
            depth: 1,
            overrideAccess: false,
            user,
          })
        : Promise.resolve(emptyPage as never),
      showHardware
        ? payload.find({
            collection: 'identity-cases',
            limit: 200,
            where: { or: [{ asset: { equals: asset.id } }, { candidate: { equals: asset.id } }] },
            depth: 0,
            overrideAccess: false,
            user,
          })
        : Promise.resolve(emptyPage as never),
      writable
        ? payload.find({
            collection: 'assets',
            limit: 200,
            where: {
              and: [
                { site: { equals: site } },
                { id: { not_equals: asset.id } },
                { lifecycle: { equals: 'active' } },
              ],
            },
            depth: 0,
            overrideAccess: false,
            user,
          })
        : Promise.resolve(emptyPage as never),
      writable
        ? payload.find({
            collection: 'sites',
            limit: 200,
            where: isAdmin ? {} : { id: { in: writableSiteIDs } },
            depth: 0,
            overrideAccess: false,
            user,
          })
        : Promise.resolve(emptyPage as never),
    ])
  const recordLink = (collection: string, id: string, label: string) => (
    <Link href={`${admin}/collections/${collection}/${id}`}>{label}</Link>
  )
  const panelTruncated =
    endpoints.hasNextPage ||
    services.hasNextPage ||
    identifiers.hasNextPage ||
    installations.hasNextPage ||
    cases.hasNextPage
  const actionChoicesTruncated = targets.hasNextPage || sites.hasNextPage

  return (
    <section className="asset-view__section asset-view__section--wide device-identity">
      <div className="asset-view__section-heading">
        <h2>{view === 'network' ? 'Network identity' : 'Physical identity'}</h2>
        <span>{view === 'network' ? 'Scoped bindings' : 'Hardware relationships'}</span>
      </div>
      <dl className="asset-view__details">
        <div className="asset-view__detail asset-view__detail--wide">
          <dt>Hardware UUID</dt>
          <dd>
            <code>{asset.uuid || 'Legacy record — migration required'}</code>
          </dd>
        </div>
        <div className="asset-view__detail">
          <dt>Physical kind</dt>
          <dd>{asset.physicalKind || 'unknown'}</dd>
        </div>
        <div className="asset-view__detail">
          <dt>Lifecycle</dt>
          <dd>{asset.lifecycle || 'active'}</dd>
        </div>
        <div className="asset-view__detail">
          <dt>Maintenance baseline</dt>
          <dd>{asset.baselined ? 'Baselined' : 'Unbaselined'}</dd>
        </div>
      </dl>
      {asset.mergedInto ? (
        <p>
          Merged into {recordLink('assets', idOf(asset.mergedInto), idOf(asset.mergedInto))}.
          Original evidence remains in this record.
        </p>
      ) : null}
      {asset.replacedBy ? (
        <p>Replaced by {recordLink('assets', idOf(asset.replacedBy), idOf(asset.replacedBy))}.</p>
      ) : null}
      {panelTruncated ? <p role="status">Showing the first 200 related identity records.</p> : null}
      {actionChoicesTruncated ? (
        <p role="status">Action selectors show the first 200 matching assets or sites.</p>
      ) : null}
      {showHardware ? (
        <>
          <h3>Hardware identifiers</h3>
          {identifiers.docs.length ? (
            <ul>
              {identifiers.docs.map((identifier) => (
                <li key={identifier.id}>
                  {recordLink(
                    'asset-identifiers',
                    identifier.id,
                    `${identifier.authority} / ${identifier.manufacturer} / ${identifier.scope} / ${identifier.serial}`,
                  )}{' '}
                  — {identifier.state}
                </li>
              ))}
            </ul>
          ) : (
            <p>Provisional identity. No accepted hardware key has been recorded.</p>
          )}
          <h3>Chassis and modules</h3>
          <ul>
            {installations.docs.map((installation) => {
              const peer =
                idOf(installation.parent) === asset.id ? installation.module : installation.parent
              return (
                <li key={installation.id}>
                  {idOf(peer)
                    ? recordLink(
                        'assets',
                        idOf(peer),
                        peer && typeof peer === 'object' ? peer.name : idOf(peer),
                      )
                    : 'Unavailable component'}
                  {' · '}
                  {recordLink(
                    'asset-installations',
                    installation.id,
                    installation.slotPath
                      ? `Slot ${installation.slotPath}`
                      : 'Position not reported',
                  )}
                  {installation.removedAt
                    ? ` · removed ${formatDateTime(installation.removedAt)}`
                    : ' · installed'}
                </li>
              )
            })}
          </ul>
          {cases.docs.length ? (
            <>
              <h3>Identity review</h3>
              <ul>
                {cases.docs.map((item) => (
                  <li key={item.id}>
                    {recordLink('identity-cases', item.id, `${item.kind}: ${item.reason}`)} (
                    {item.status})
                    {array(record(item.evidence).devices).length > 1 ? (
                      <div
                        aria-label="Reported interface evidence"
                        className="device-identity__case-devices"
                        role="group"
                      >
                        {typeof record(record(item.evidence).chassisID).hex === 'string' ? (
                          <p>
                            LLDP chassis ID (subtype{' '}
                            {String(record(record(item.evidence).chassisID).subtype)}):{' '}
                            <code>{String(record(record(item.evidence).chassisID).hex)}</code>
                          </p>
                        ) : null}
                        {array(record(item.evidence).devices).map((entry, deviceIndex) => {
                          const device = record(entry)
                          const assetID =
                            typeof device.assetID === 'string' ? device.assetID : undefined
                          return (
                            <section key={assetID || deviceIndex}>
                              <h4>
                                {assetID
                                  ? recordLink('assets', assetID, `Asset ${assetID}`)
                                  : `Interface group ${deviceIndex + 1}`}
                              </h4>
                              <ul>
                                {array(device.interfaces).map((entry, interfaceIndex) => {
                                  const networkInterface = record(entry)
                                  const cdp = array(networkInterface.cdp).map(record)
                                  return (
                                    <li
                                      key={
                                        typeof networkInterface.macAddress === 'string'
                                          ? networkInterface.macAddress
                                          : interfaceIndex
                                      }
                                    >
                                      <code>
                                        {String(networkInterface.macAddress || 'Unknown MAC')}
                                      </code>
                                      {array(networkInterface.lldpPortIDs).length ? (
                                        <span>
                                          {' · LLDP port '}
                                          {array(networkInterface.lldpPortIDs).join(', ')}
                                        </span>
                                      ) : null}
                                      {cdp.length ? (
                                        <span>
                                          {' · CDP '}
                                          {cdp
                                            .map(
                                              (item) =>
                                                `${String(item.deviceID || 'unknown device')}${
                                                  item.portID ? ` (${String(item.portID)})` : ''
                                                }`,
                                            )
                                            .join(', ')}
                                        </span>
                                      ) : null}
                                    </li>
                                  )
                                })}
                              </ul>
                            </section>
                          )
                        })}
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </>
      ) : null}
      {showNetwork ? (
        <>
          <h3>Network endpoints</h3>
          <ul>
            {endpoints.docs.map((endpoint) => (
              <li key={endpoint.id}>
                {recordLink(
                  'network-endpoints',
                  endpoint.id,
                  endpoint.macAddress || endpoint.interfaceKey || endpoint.id,
                )}{' '}
                · {endpoint.addresses?.map(({ address }) => address).join(', ') || 'No recorded IP'}
                {' · '}
                {endpoint.endedAt
                  ? `Ended ${formatDateTime(endpoint.endedAt)}`
                  : `${endpoint.reachability} · last seen ${formatDateTime(endpoint.lastSeen)}`}
                {endpoint.vlans?.length
                  ? ` · VLANs ${endpoint.vlans.map(({ idNumber }) => idNumber).join(', ')}`
                  : null}
              </li>
            ))}
          </ul>
          <h3>Service bindings</h3>
          <ul>
            {services.docs.map((service) => (
              <li key={service.id}>
                {recordLink(
                  'service-bindings',
                  service.id,
                  `${service.protocol} · ${service.address || 'address unknown'} · ${service.transport}/${service.port ?? '—'}`,
                )}
                {service.endedAt ? ' (historical)' : ''}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {showHardware && writable ? (
        <>
          <p>
            <Link href={`${admin}/collections/asset-identifiers/create`}>
              Record verified hardware identity
            </Link>
            {' · '}
            <Link href={`${admin}/collections/network-endpoints/create`}>Add endpoint</Link>
            {' · '}
            <Link href={`${admin}/collections/asset-installations/create`}>Install a module</Link>
          </p>
          <IdentityActions
            assetID={asset.id}
            apiRoute={payload.config.routes.api}
            endpoints={endpoints.docs
              .filter(({ endedAt }) => !endedAt)
              .map((endpoint) => ({
                id: endpoint.id,
                label: endpoint.macAddress || endpoint.interfaceKey || endpoint.id,
              }))}
            identifiers={identifiers.docs.map((identifier) => ({
              id: identifier.id,
              label: `${identifier.scope}: ${identifier.serial}`,
            }))}
            targets={targets.docs.map((target) => ({ id: target.id, label: target.name }))}
            sites={sites.docs
              .filter(({ id }) => id !== site)
              .map((site) => ({ id: site.id, label: site.path || site.name }))}
          />
        </>
      ) : null}
    </section>
  )
}
