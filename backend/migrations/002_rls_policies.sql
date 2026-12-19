-- ============================================================================
-- RAKSHAK Phase 7B — Migration 002: Row Level Security (RLS) & Safe RPCs
-- ============================================================================
-- Uses SECURITY DEFINER helper functions with fixed search_path = public
-- to avoid recursive RLS lookups and enforce atomic membership/invite rules.
-- ============================================================================

-- ── Helper Functions (Non-Recursive RLS Evaluators) ──────────────────────────
create or replace function public.is_active_family_member(p_family_id uuid, p_user_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.family_members fm
    where fm.family_id = p_family_id
      and fm.user_id = p_user_id
      and fm.status = 'ACTIVE'
  );
$$;

create or replace function public.is_family_admin(p_family_id uuid, p_user_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.family_members fm
    where fm.family_id = p_family_id
      and fm.user_id = p_user_id
      and fm.role = 'ADMIN'
      and fm.status = 'ACTIVE'
  );
$$;

create or replace function public.shares_active_family(p_user_a uuid, p_user_b uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.family_members a
    join public.family_members b on a.family_id = b.family_id
    where a.user_id = p_user_a
      and b.user_id = p_user_b
      and a.status = 'ACTIVE'
      and b.status = 'ACTIVE'
  );
$$;

create or replace function public.can_read_analysis(p_analysis_id uuid, p_user_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.analysis_results ar
    where ar.id = p_analysis_id
      and (
        ar.owner_user_id = p_user_id
        or exists (
          select 1
          from public.family_checks fc
          join public.family_members fm on fm.family_id = fc.family_id
          where fc.analysis_id = ar.id
            and fm.user_id = p_user_id
            and fm.status = 'ACTIVE'
        )
      )
  );
$$;

create or replace function public.current_user_email()
returns citext
language sql
stable
security definer
set search_path = public
as $$
  select email::citext from auth.users where id = auth.uid();
$$;

-- ── Atomic RPC: Create Family (Creator Automatically Becomes ADMIN) ──────────
create or replace function public.create_family_with_admin(p_name text)
returns public.families
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_clean text := trim(coalesce(p_name, ''));
  v_family public.families;
begin
  if v_uid is null then
    raise exception 'Authentication required' using errcode = '42501';
  end if;
  if char_length(v_clean) < 2 or char_length(v_clean) > 80 then
    raise exception 'Family name must be between 2 and 80 characters' using errcode = '22023';
  end if;

  insert into public.families (name, created_by)
  values (v_clean, v_uid)
  returning * into v_family;

  insert into public.family_members (
    family_id,
    user_id,
    role,
    status,
    share_future_analyses,
    share_alert_summaries,
    share_full_message_text,
    consent_accepted_at
  )
  values (v_family.id, v_uid, 'ADMIN', 'ACTIVE', false, false, false, now());

  return v_family;
end;
$$;

-- ── Atomic RPC: Accept Family Invitation with Explicit Sharing Consent ───────
create or replace function public.accept_family_invitation(
  p_invitation_id uuid,
  p_share_analyses boolean default false,
  p_share_alerts boolean default false,
  p_share_full_text boolean default false
)
returns public.family_members
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_email citext;
  v_inv public.family_invitations;
  v_member public.family_members;
begin
  if v_uid is null then
    raise exception 'Authentication required' using errcode = '42501';
  end if;

  select email::citext into v_email from auth.users where id = v_uid;

  select * into v_inv
  from public.family_invitations
  where id = p_invitation_id
  for update;

  if not found then
    raise exception 'Invitation not found' using errcode = 'P0002';
  end if;

  if v_inv.status <> 'PENDING' then
    raise exception 'Invitation is no longer pending (status: %)', v_inv.status using errcode = '22023';
  end if;

  if v_inv.expires_at <= now() then
    update public.family_invitations set status = 'EXPIRED' where id = v_inv.id;
    raise exception 'Invitation has expired' using errcode = '22023';
  end if;

  -- Verify authenticated user strictly matches the invited recipient
  if v_inv.invite_method = 'USERNAME' and v_inv.invitee_user_id <> v_uid then
    raise exception 'This invitation belongs to another user' using errcode = '42501';
  end if;
  if v_inv.invite_method = 'EMAIL' and (v_email is null or v_inv.invitee_email <> v_email) then
    raise exception 'Authenticated email does not match invitation recipient' using errcode = '42501';
  end if;

  -- Create or reactivate membership (always as MEMBER; never escalates to ADMIN)
  insert into public.family_members (
    family_id,
    user_id,
    role,
    status,
    share_future_analyses,
    share_alert_summaries,
    share_full_message_text,
    consent_accepted_at,
    joined_at,
    ended_at
  )
  values (
    v_inv.family_id,
    v_uid,
    'MEMBER',
    'ACTIVE',
    coalesce(p_share_analyses, false),
    coalesce(p_share_alerts, false),
    coalesce(p_share_full_text, false),
    now(),
    now(),
    null
  )
  on conflict (family_id, user_id) do update
  set status = 'ACTIVE',
      share_future_analyses = coalesce(p_share_analyses, false),
      share_alert_summaries = coalesce(p_share_alerts, false),
      share_full_message_text = coalesce(p_share_full_text, false),
      consent_accepted_at = now(),
      ended_at = null,
      updated_at = now()
  returning * into v_member;

  update public.family_invitations
  set status = 'ACCEPTED',
      invitee_user_id = v_uid,
      accepted_at = now()
  where id = v_inv.id;

  return v_member;
end;
$$;

-- ── Safe Username Lookup RPC (returns minimal non-private fields only) ───────
create or replace function public.lookup_profile_by_username(p_username text)
returns table (id uuid, username text, full_name text)
language sql
stable
security definer
set search_path = public
as $$
  select p.id, p.username::text, p.full_name
  from public.profiles p
  where auth.uid() is not null
    and p.username = lower(trim(p_username))::citext
  limit 1;
$$;

-- ── Enable RLS on ALL Exposed Tables ─────────────────────────────────────────
alter table public.profiles enable row level security;
alter table public.user_preferences enable row level security;
alter table public.families enable row level security;
alter table public.family_members enable row level security;
alter table public.family_invitations enable row level security;
alter table public.analysis_results enable row level security;
alter table public.analysis_perspectives enable row level security;
alter table public.family_checks enable row level security;
alter table public.alerts enable row level security;
alter table public.documented_cases enable row level security;
alter table public.community_reports enable row level security;
alter table public.notifications enable row level security;

-- ── profiles policies ────────────────────────────────────────────────────────
drop policy if exists profiles_select_self_or_family on public.profiles;
create policy profiles_select_self_or_family on public.profiles
  for select using (
    auth.uid() = id
    or public.shares_active_family(auth.uid(), id)
  );

drop policy if exists profiles_insert_self on public.profiles;
create policy profiles_insert_self on public.profiles
  for insert with check (auth.uid() = id);

drop policy if exists profiles_update_self on public.profiles;
create policy profiles_update_self on public.profiles
  for update using (auth.uid() = id)
  with check (auth.uid() = id);

-- ── user_preferences policies ────────────────────────────────────────────────
drop policy if exists user_preferences_all_self on public.user_preferences;
create policy user_preferences_all_self on public.user_preferences
  for all using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- ── families policies ────────────────────────────────────────────────────────
drop policy if exists families_select_member on public.families;
create policy families_select_member on public.families
  for select using (public.is_active_family_member(id, auth.uid()));

drop policy if exists families_insert_creator on public.families;
create policy families_insert_creator on public.families
  for insert with check (created_by = auth.uid());

drop policy if exists families_update_admin on public.families;
create policy families_update_admin on public.families
  for update using (public.is_family_admin(id, auth.uid()))
  with check (public.is_family_admin(id, auth.uid()));

drop policy if exists families_delete_admin on public.families;
create policy families_delete_admin on public.families
  for delete using (public.is_family_admin(id, auth.uid()));

-- ── family_members policies (no self-join INSERT allowed for clients!) ───────
drop policy if exists family_members_select_same_family on public.family_members;
create policy family_members_select_same_family on public.family_members
  for select using (
    user_id = auth.uid()
    or public.is_active_family_member(family_id, auth.uid())
  );

drop policy if exists family_members_update_self_or_admin on public.family_members;
create policy family_members_update_self_or_admin on public.family_members
  for update using (
    (user_id = auth.uid() and status = 'ACTIVE')
    or public.is_family_admin(family_id, auth.uid())
  )
  with check (
    (user_id = auth.uid())
    or public.is_family_admin(family_id, auth.uid())
  );
-- Note: Direct client INSERT/DELETE into family_members is blocked (no policy).
-- Membership creation happens strictly via create_family_with_admin / accept_family_invitation.
-- Prevent role self-escalation with a trigger:
create or replace function public.prevent_member_role_self_escalation()
returns trigger
language plpgsql
as $$
begin
  -- Allow service role / SECURITY DEFINER backend updates (where auth.uid() is null)
  if auth.uid() is not null and new.role <> old.role then
    if not public.is_family_admin(old.family_id, auth.uid()) then
      raise exception 'Only a family administrator can change member roles' using errcode = '42501';
    end if;
  end if;
  -- Prevent non-admins from reactivating themselves after leaving/removal
  if auth.uid() is not null and old.status <> 'ACTIVE' and new.status = 'ACTIVE' then
    raise exception 'Removed or departed members cannot self-reactivate' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_prevent_role_escalation on public.family_members;
create trigger trg_prevent_role_escalation
  before update on public.family_members
  for each row execute function public.prevent_member_role_self_escalation();

-- ── family_invitations policies ──────────────────────────────────────────────
drop policy if exists family_invitations_select_admin_or_invitee on public.family_invitations;
create policy family_invitations_select_admin_or_invitee on public.family_invitations
  for select using (
    public.is_family_admin(family_id, auth.uid())
    or invitee_user_id = auth.uid()
    or (invitee_email is not null and invitee_email = public.current_user_email())
  );

drop policy if exists family_invitations_insert_admin on public.family_invitations;
create policy family_invitations_insert_admin on public.family_invitations
  for insert with check (
    inviter_user_id = auth.uid()
    and public.is_family_admin(family_id, auth.uid())
  );

drop policy if exists family_invitations_update_admin_or_invitee on public.family_invitations;
create policy family_invitations_update_admin_or_invitee on public.family_invitations
  for update using (
    public.is_family_admin(family_id, auth.uid())
    or invitee_user_id = auth.uid()
    or (invitee_email is not null and invitee_email = public.current_user_email())
  );

-- ── analysis_results policies ────────────────────────────────────────────────
drop policy if exists analysis_results_select_owner_or_shared on public.analysis_results;
create policy analysis_results_select_owner_or_shared on public.analysis_results
  for select using (public.can_read_analysis(id, auth.uid()));

drop policy if exists analysis_results_insert_owner on public.analysis_results;
create policy analysis_results_insert_owner on public.analysis_results
  for insert with check (
    owner_user_id = auth.uid()
    and is_legacy_unowned = false
  );

drop policy if exists analysis_results_update_owner on public.analysis_results;
create policy analysis_results_update_owner on public.analysis_results
  for update using (owner_user_id = auth.uid())
  with check (owner_user_id = auth.uid());

drop policy if exists analysis_results_delete_owner on public.analysis_results;
create policy analysis_results_delete_owner on public.analysis_results
  for delete using (owner_user_id = auth.uid());

-- ── analysis_perspectives policies ───────────────────────────────────────────
drop policy if exists analysis_perspectives_select_parent on public.analysis_perspectives;
create policy analysis_perspectives_select_parent on public.analysis_perspectives
  for select using (public.can_read_analysis(analysis_id, auth.uid()));

drop policy if exists analysis_perspectives_insert_owner on public.analysis_perspectives;
create policy analysis_perspectives_insert_owner on public.analysis_perspectives
  for insert with check (
    exists (
      select 1 from public.analysis_results ar
      where ar.id = analysis_id
        and ar.owner_user_id = auth.uid()
    )
  );

-- ── family_checks policies ───────────────────────────────────────────────────
drop policy if exists family_checks_select_owner_or_member on public.family_checks;
create policy family_checks_select_owner_or_member on public.family_checks
  for select using (
    owner_user_id = auth.uid()
    or public.is_active_family_member(family_id, auth.uid())
  );

drop policy if exists family_checks_insert_owner_active_member on public.family_checks;
create policy family_checks_insert_owner_active_member on public.family_checks
  for insert with check (
    owner_user_id = auth.uid()
    and public.is_active_family_member(family_id, auth.uid())
    and exists (
      select 1 from public.analysis_results ar
      where ar.id = analysis_id
        and ar.owner_user_id = auth.uid()
    )
  );

drop policy if exists family_checks_update_owner on public.family_checks;
create policy family_checks_update_owner on public.family_checks
  for update using (owner_user_id = auth.uid())
  with check (owner_user_id = auth.uid());

drop policy if exists family_checks_delete_owner on public.family_checks;
create policy family_checks_delete_owner on public.family_checks
  for delete using (owner_user_id = auth.uid());

-- ── alerts policies ──────────────────────────────────────────────────────────
drop policy if exists alerts_select_owner_or_family on public.alerts;
create policy alerts_select_owner_or_family on public.alerts
  for select using (
    owner_user_id = auth.uid()
    or (family_id is not null and public.is_active_family_member(family_id, auth.uid()))
  );

drop policy if exists alerts_insert_owner on public.alerts;
create policy alerts_insert_owner on public.alerts
  for insert with check (
    owner_user_id = auth.uid()
    and (family_id is null or public.is_active_family_member(family_id, auth.uid()))
  );

drop policy if exists alerts_update_owner on public.alerts;
create policy alerts_update_owner on public.alerts
  for update using (owner_user_id = auth.uid())
  with check (
    owner_user_id = auth.uid()
    and (family_id is null or public.is_active_family_member(family_id, auth.uid()))
  );

drop policy if exists alerts_delete_owner on public.alerts;
create policy alerts_delete_owner on public.alerts
  for delete using (owner_user_id = auth.uid());

-- ── documented_cases policies (public read, admin/service writes only) ───────
drop policy if exists documented_cases_public_read on public.documented_cases;
create policy documented_cases_public_read on public.documented_cases
  for select using (true);

-- ── community_reports policies (writes via backend; raw content private) ─────
drop policy if exists community_reports_insert_any on public.community_reports;
create policy community_reports_insert_any on public.community_reports
  for insert with check (
    submitted_by is null or submitted_by = auth.uid()
  );
-- Aggregate counts are served via backend /whisper/stats (no public SELECT of raw reports).

-- ── notifications policies ───────────────────────────────────────────────────
drop policy if exists notifications_select_self on public.notifications;
create policy notifications_select_self on public.notifications
  for select using (user_id = auth.uid());

drop policy if exists notifications_update_self on public.notifications;
create policy notifications_update_self on public.notifications
  for update using (user_id = auth.uid())
  with check (user_id = auth.uid());

drop policy if exists notifications_delete_self on public.notifications;
create policy notifications_delete_self on public.notifications
  for delete using (user_id = auth.uid());

-- ── Grant execute permissions on safe RPCs to authenticated users ────────────
grant execute on function public.create_family_with_admin(text) to authenticated;
grant execute on function public.accept_family_invitation(uuid, boolean, boolean, boolean) to authenticated;
grant execute on function public.lookup_profile_by_username(text) to authenticated;
