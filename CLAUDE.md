# fixloop

Follow PLAN.md; build one stage at a time; tests first.

- Commit after each passing checklist item.
- `ledger.ts` owns every status change: never edit a finding's `status` anywhere else.
