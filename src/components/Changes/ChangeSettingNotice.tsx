import type { PayloadRequest } from 'payload'
import { getAuthorization } from '@/access/authorization'

const ChangeSettingNotice = async ({ req }: { req: PayloadRequest }) => {
  if (!(await getAuthorization(req)).isAdmin) return null
  const { totalDocs } = await req.payload.count({
    collection: 'changes',
    overrideAccess: true,
    req,
    where: { status: { in: ['scheduled', 'in-progress'] } },
  })
  return (
    <p className="field-description">
      Disabling hides the register and preserves its records and history.
      {totalDocs > 0
        ? ` Scheduled or in progress: ${totalDocs}. Review this work before disabling.`
        : ''}
    </p>
  )
}

export default ChangeSettingNotice
