import { Banner, Link } from '@payloadcms/ui'
import type { UIFieldServerComponent } from 'payload'
import { relationshipID } from '@/access/authorization'
import { findChangeConflicts } from '@/application/changeScope'
import { changeStatusLabel } from '@/domain/changes'

const utc = (value: string) =>
  new Intl.DateTimeFormat('en-GB', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'UTC',
  }).format(new Date(value))

const ChangeHistory: UIFieldServerComponent = async ({ id, siblingData, req }) => {
  if (!id || !req.user) return null
  const site = relationshipID(siblingData.site)
  const { plannedStart, plannedEnd, status } = siblingData
  const conflicts =
    typeof site === 'string' &&
    typeof plannedStart === 'string' &&
    typeof plannedEnd === 'string' &&
    ['draft', 'review', 'scheduled'].includes(status)
      ? await findChangeConflicts(req, { id: String(id), site, plannedStart, plannedEnd })
      : undefined
  const history = await req.payload.find({
    collection: 'audit-logs',
    overrideAccess: false,
    req,
    depth: 0,
    limit: 15,
    sort: '-createdAt',
    where: { targetCollection: { equals: 'changes' }, documentID: { equals: String(id) } },
    select: { action: true, actorID: true, actorName: true, changes: true, createdAt: true },
  })
  return (
    <>
      {conflicts?.totalDocs ? (
        <Banner type="warning">
          <strong>Overlapping change windows</strong>
          <ul>
            {conflicts.docs.map((change) => (
              <li key={change.id}>
                <Link href={`${req.payload.config.routes.admin}/collections/changes/${change.id}`}>
                  {change.changeNumber}: {change.title}
                </Link>
                {change.plannedStart && change.plannedEnd
                  ? ` (${utc(change.plannedStart)} to ${utc(change.plannedEnd)} UTC)`
                  : ''}
              </li>
            ))}
          </ul>
          {conflicts.totalDocs > conflicts.docs.length ? (
            <p>{conflicts.totalDocs} visible overlaps in total.</p>
          ) : null}
        </Banner>
      ) : null}
      <section aria-label="Change history">
        <h3>Change history</h3>
        {history.docs.length ? (
          <ul>
            {history.docs.map((entry) => {
              const changes = entry.changes as {
                status?: { after?: unknown }
                returnReason?: { after?: unknown }
                cancellationReason?: { after?: unknown }
              } | null
              const statusLabel = changeStatusLabel(changes?.status?.after)
              const note = changes?.cancellationReason?.after ?? changes?.returnReason?.after
              return (
                <li key={entry.id}>
                  {utc(entry.createdAt)} UTC:{' '}
                  {entry.actorName ||
                    (entry.actorID ? `User ${entry.actorID.slice(-6)}` : 'System')}
                  {entry.action === 'create'
                    ? ' created the change'
                    : statusLabel
                      ? ` set status to ${statusLabel}`
                      : ' updated the record'}
                  {typeof note === 'string' ? `: ${note}` : ''}
                </li>
              )
            })}
          </ul>
        ) : (
          <p>No history is available.</p>
        )}
        {history.totalDocs > history.docs.length ? (
          <p>Showing the latest {history.docs.length} entries.</p>
        ) : null}
      </section>
    </>
  )
}

export default ChangeHistory
