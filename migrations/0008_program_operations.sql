-- 0008: enrollment changes, task events and safety hold (docs 23, 38, 45, 54; S4-04).
-- Resume returns to the state the enrollment was paused from (front ENG-06).
ALTER TABLE public.enrollment ADD COLUMN paused_from text
  CHECK (paused_from IN ('baseline', 'active', 'maintenance'));
ALTER TABLE public.enrollment ADD CONSTRAINT enrollment_paused_from
  CHECK (paused_from IS NULL OR state = 'paused');
-- Event ids equal their operation ids so a client can name an event it
-- created offline when correcting it (contract gap C45).
ALTER TABLE public.task_event ADD CONSTRAINT task_event_id_is_operation
  CHECK (id = operation_id);
