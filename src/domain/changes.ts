export const changeStatuses = [
  { value: 'draft', label: 'Draft' },
  { value: 'review', label: 'Awaiting approval' },
  { value: 'scheduled', label: 'Scheduled' },
  { value: 'in-progress', label: 'In progress' },
  { value: 'closed', label: 'Closed' },
  { value: 'cancelled', label: 'Cancelled' },
] as const

export type ChangeStatus = (typeof changeStatuses)[number]['value']

export const changeTransitions: Record<ChangeStatus, readonly ChangeStatus[]> = {
  draft: ['review', 'cancelled'],
  review: ['draft', 'scheduled', 'cancelled'],
  scheduled: ['draft', 'in-progress', 'cancelled'],
  'in-progress': ['closed'],
  closed: [],
  cancelled: [],
}

export const changeStatusLabel = (status: unknown) =>
  changeStatuses.find(({ value }) => value === status)?.label
