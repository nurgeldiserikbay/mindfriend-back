-- 0003: user runtime grants from contracts/postgres-grants-draft.sql (roles
-- are provisioned outside migrations, see db/roles.sql).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO mf_user_runtime;
GRANT SELECT ON public.program_version, public.program_card TO mf_user_runtime;
GRANT SELECT, INSERT, UPDATE ON public.goal, public.enrollment, public.task_occurrence,
  public.observation, public.check_in, public.journal_entry, public.adaptation_proposal TO mf_user_runtime;
GRANT SELECT, INSERT ON public.task_event, public.consent, public.sync_change TO mf_user_runtime;
GRANT SELECT, INSERT, UPDATE ON public.idempotency TO mf_user_runtime;
GRANT SELECT ON public.sync_owner_state TO mf_user_runtime;
GRANT UPDATE(owner_id) ON public.sync_owner_state TO mf_user_runtime;
-- Own account row only, no identity columns.
GRANT SELECT(id, status, created_at) ON public.account TO mf_user_runtime;
-- No DELETE, no auth/session/token tables, no role management.
