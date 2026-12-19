-- ============================================================================
-- RAKSHAK Phase 7B — Migration 001: Initial PostgreSQL Schema
-- ============================================================================
-- Target: Supabase PostgreSQL 15+
-- Safe & Idempotent: uses IF NOT EXISTS and CREATE OR REPLACE where possible.
-- Never touches unrelated tables outside public.rakshak_* / listed domain tables.
-- ============================================================================

create extension if not exists "pgcrypto";
create extension if not exists "citext";

-- ── Utility trigger: keep updated_at fresh ───────────────────────────────────
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- ── A. profiles (1:1 with auth.users; email intentionally not exposed here) ──
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username citext unique not null check (username::text ~ '^[a-z0-9][a-z0-9_]{2,29}$'),
  full_name text not null check (char_length(trim(full_name)) between 1 and 80),
  avatar_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

drop trigger if exists trg_profiles_updated_at on public.profiles;
create trigger trg_profiles_updated_at
  before update on public.profiles
  for each row execute function public.set_updated_at();

-- ── B. user_preferences ──────────────────────────────────────────────────────
create table if not exists public.user_preferences (
  user_id uuid primary key references auth.users(id) on delete cascade,
  preferred_language text not null default 'en'
    check (preferred_language in ('en','hi','mr','te','ta','gu','bn','pa')),
  email_notifications boolean not null default true,
  in_app_notifications boolean not null default true,
  default_share_analyses boolean not null default false,
  default_share_alerts boolean not null default false,
  default_share_full_text boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

drop trigger if exists trg_user_preferences_updated_at on public.user_preferences;
create trigger trg_user_preferences_updated_at
  before update on public.user_preferences
  for each row execute function public.set_updated_at();

-- ── Auto-create profile & preferences on Supabase Auth signup ────────────────
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_full_name text;
  v_raw_username text;
  v_username text;
  v_suffix text;
begin
  v_full_name := coalesce(
    nullif(trim(new.raw_user_meta_data ->> 'full_name'), ''),
    nullif(trim(split_part(coalesce(new.email, 'user'), '@', 1)), ''),
    'Rakshak User'
  );
  v_full_name := left(v_full_name, 80);

  v_raw_username := lower(regexp_replace(
    coalesce(new.raw_user_meta_data ->> 'username', ''),
    '[^a-z0-9_]',
    '',
    'g'
  ));

  if v_raw_username ~ '^[a-z0-9][a-z0-9_]{2,29}$' then
    v_username := v_raw_username;
  else
    v_suffix := substr(replace(new.id::text, '-', ''), 1, 8);
    v_username := 'user_' || v_suffix;
  end if;

  -- Avoid username collisions during automatic trigger creation
  if exists (select 1 from public.profiles where username = v_username::citext) then
    v_suffix := substr(replace(gen_random_uuid()::text, '-', ''), 1, 6);
    v_username := left(v_username, 23) || '_' || v_suffix;
  end if;

  insert into public.profiles (id, username, full_name)
  values (new.id, v_username::citext, v_full_name)
  on conflict (id) do nothing;

  insert into public.user_preferences (user_id)
  values (new.id)
  on conflict (user_id) do nothing;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ── C. families ──────────────────────────────────────────────────────────────
create table if not exists public.families (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(trim(name)) between 2 and 80),
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

drop trigger if exists trg_families_updated_at on public.families;
create trigger trg_families_updated_at
  before update on public.families
  for each row execute function public.set_updated_at();

-- ── D. family_members (multi-family safe, per-family sharing consent) ────────
create table if not exists public.family_members (
  id uuid primary key default gen_random_uuid(),
  family_id uuid not null references public.families(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'MEMBER' check (role in ('ADMIN','MEMBER')),
  status text not null default 'ACTIVE' check (status in ('ACTIVE','LEFT','REMOVED')),
  share_future_analyses boolean not null default false,
  share_alert_summaries boolean not null default false,
  share_full_message_text boolean not null default false,
  consent_accepted_at timestamptz,
  joined_at timestamptz not null default now(),
  ended_at timestamptz,
  updated_at timestamptz not null default now(),
  unique (family_id, user_id)
);

create index if not exists idx_family_members_user_active
  on public.family_members (user_id) where status = 'ACTIVE';
create index if not exists idx_family_members_family_active
  on public.family_members (family_id) where status = 'ACTIVE';

drop trigger if exists trg_family_members_updated_at on public.family_members;
create trigger trg_family_members_updated_at
  before update on public.family_members
  for each row execute function public.set_updated_at();

-- ── E. family_invitations (hashed token, email & username invites) ───────────
create table if not exists public.family_invitations (
  id uuid primary key default gen_random_uuid(),
  family_id uuid not null references public.families(id) on delete cascade,
  inviter_user_id uuid not null references auth.users(id) on delete cascade,
  invite_method text not null check (invite_method in ('EMAIL','USERNAME')),
  invitee_email citext,
  invitee_user_id uuid references auth.users(id) on delete cascade,
  invitation_token_hash text not null unique,
  status text not null default 'PENDING'
    check (status in ('PENDING','ACCEPTED','DECLINED','REVOKED','EXPIRED')),
  expires_at timestamptz not null,
  accepted_at timestamptz,
  declined_at timestamptz,
  revoked_at timestamptz,
  resent_count integer not null default 0,
  last_sent_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  check (
    (invite_method = 'EMAIL' and invitee_email is not null) or
    (invite_method = 'USERNAME' and invitee_user_id is not null)
  )
);

create unique index if not exists idx_family_invites_pending_email
  on public.family_invitations (family_id, invitee_email)
  where status = 'PENDING' and invitee_email is not null;

create unique index if not exists idx_family_invites_pending_user
  on public.family_invitations (family_id, invitee_user_id)
  where status = 'PENDING' and invitee_user_id is not null;

create index if not exists idx_family_invites_invitee_user
  on public.family_invitations (invitee_user_id, status)
  where invitee_user_id is not null;

create index if not exists idx_family_invites_invitee_email
  on public.family_invitations (invitee_email, status)
  where invitee_email is not null;

-- ── F. analysis_results (preserves all Phase 1–5 fields; zero duplication) ───
create table if not exists public.analysis_results (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid references auth.users(id) on delete set null, -- NULL ONLY for legacy unowned SQLite records
  source_type text not null default 'text'
    check (source_type in ('text','screenshot_ocr','legacy_sqlite')),
  input_text text not null,
  entities jsonb not null default '{}'::jsonb,
  claims jsonb not null default '[]'::jsonb,
  content_type text,
  overall_risk text,
  verdict text check (verdict in ('SCAM','SUSPICIOUS','CANT_BE_SURE','LOOKS_SAFE')),
  confidence text check (confidence in ('LOW','MEDIUM','HIGH')),
  risk_score integer check (risk_score between 0 and 100),
  scam_category text,
  red_flags jsonb not null default '[]'::jsonb,
  safe_next_steps jsonb not null default '[]'::jsonb,
  hindi_summary text,
  related_cases jsonb not null default '[]'::jsonb,
  risk_iq_score integer not null default 0,
  full_payload jsonb not null,
  is_public_shared boolean not null default false,
  share_token text unique,
  is_legacy_unowned boolean not null default false,
  data_origin text not null default 'USER_SUBMITTED'
    check (data_origin in ('USER_SUBMITTED','LEGACY_UNOWNED','DEMO_SEED_REFERENCE')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_analysis_results_owner_created
  on public.analysis_results (owner_user_id, created_at desc);
create index if not exists idx_analysis_results_verdict
  on public.analysis_results (verdict);
create index if not exists idx_analysis_results_category
  on public.analysis_results (scam_category);
create index if not exists idx_analysis_results_share_token
  on public.analysis_results (share_token) where share_token is not null;

drop trigger if exists trg_analysis_results_updated_at on public.analysis_results;
create trigger trg_analysis_results_updated_at
  before update on public.analysis_results
  for each row execute function public.set_updated_at();

-- ── G. analysis_perspectives (normalized 5 parallel AI analysts) ─────────────
create table if not exists public.analysis_perspectives (
  id uuid primary key default gen_random_uuid(),
  analysis_id uuid not null references public.analysis_results(id) on delete cascade,
  perspective_key text not null check (
    perspective_key in (
      'scam_patterns',
      'language_analysis',
      'link_number_check',
      'story_plausibility',
      'alternative_view'
    )
  ),
  status text not null default 'COMPLETED' check (status in ('COMPLETED','FAILED','UNAVAILABLE')),
  summary text,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  unique (analysis_id, perspective_key)
);

create index if not exists idx_analysis_perspectives_analysis
  on public.analysis_perspectives (analysis_id);

-- ── H. family_checks (zero-duplication sharing link between analysis & family)
create table if not exists public.family_checks (
  id uuid primary key default gen_random_uuid(),
  analysis_id uuid not null references public.analysis_results(id) on delete cascade,
  family_id uuid not null references public.families(id) on delete cascade,
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  include_full_text boolean not null default false,
  impersonation_risk text not null default 'LOW' check (impersonation_risk in ('LOW','MEDIUM','HIGH')),
  signal_count integer not null default 0,
  signals jsonb not null default '[]'::jsonb,
  emergency_warning boolean not null default false,
  shared_at timestamptz not null default now(),
  unique (analysis_id, family_id)
);

create index if not exists idx_family_checks_family_shared
  on public.family_checks (family_id, shared_at desc);
create index if not exists idx_family_checks_owner
  on public.family_checks (owner_user_id, shared_at desc);

-- ── I. alerts (user-owned sanitized alerts; shareable to a family) ───────────
create table if not exists public.alerts (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  analysis_id uuid references public.analysis_results(id) on delete set null,
  family_id uuid references public.families(id) on delete set null, -- NULL = private alert
  impersonation_risk text not null check (impersonation_risk in ('LOW','MEDIUM','HIGH')),
  verdict text not null check (verdict in ('SCAM','SUSPICIOUS','CANT_BE_SURE','LOOKS_SAFE')),
  scam_category text not null default 'UNKNOWN',
  sanitized_summary text not null,
  share_text text not null,
  contains_personal_data boolean not null default false,
  created_at timestamptz not null default now()
);

create index if not exists idx_alerts_owner_created
  on public.alerts (owner_user_id, created_at desc);
create index if not exists idx_alerts_family_created
  on public.alerts (family_id, created_at desc) where family_id is not null;

-- ── J. documented_cases (shared reference cases replacing SQLite `cases`) ────
create table if not exists public.documented_cases (
  id integer primary key,
  case_code text unique,
  name text not null,
  description text,
  upi_ids jsonb not null default '[]'::jsonb,
  phones jsonb not null default '[]'::jsonb,
  domains jsonb not null default '[]'::jsonb,
  social_handles jsonb not null default '[]'::jsonb,
  sebi_regs jsonb not null default '[]'::jsonb,
  patterns jsonb not null default '[]'::jsonb,
  scam_dna_steps jsonb not null default '[]'::jsonb,
  risk text,
  reported_count integer not null default 0,
  is_demo_reference boolean not null default true,
  data_origin text not null default 'DEMO_SEED_REFERENCE',
  created_at timestamptz not null default now()
);

-- ── K. community_reports (Whisper Network) ───────────────────────────────────
create table if not exists public.community_reports (
  id bigint generated always as identity primary key,
  submitted_by uuid references auth.users(id) on delete set null,
  content text not null,
  extracted_entities jsonb not null default '{}'::jsonb,
  submitter_hash text not null,
  is_legacy_unowned boolean not null default false,
  legacy_dedupe_key text unique,
  created_at timestamptz not null default now()
);

create index if not exists idx_community_reports_created
  on public.community_reports (created_at desc);

-- ── L. notifications (in-app notifications for invites & family alerts) ──────
create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  type text not null check (
    type in ('family_invite','invite_accepted','invite_declined','family_alert','member_removed')
  ),
  title text not null,
  body text not null,
  metadata jsonb not null default '{}'::jsonb,
  read_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_notifications_user_unread
  on public.notifications (user_id, created_at desc) where read_at is null;
