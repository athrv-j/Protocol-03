# RAKSHAK Phase 7B–7D Deployment & Supabase Cutover Guide

## 1. Supabase Setup (Manual Developer Steps)
1. Open your Supabase project SQL Editor and run in order:
   - `backend/migrations/001_initial_schema.sql`
   - `backend/migrations/002_rls_policies.sql`
2. In **Authentication → URL Configuration**:
   - Set **Site URL** to your Vercel URL (or `http://localhost:5173` locally).
   - Add Redirect URLs:
     - `http://localhost:5173/auth/callback`
     - `http://localhost:5173/reset-password`
     - `https://<your-vercel-domain>/auth/callback`
     - `https://<your-vercel-domain>/reset-password`
3. Verify your JWT signing mode in **Settings → API / JWT Keys**:
   - Asymmetric JWKS (`ES256`/`RS256`) works automatically via `SUPABASE_URL`.
   - If your project uses legacy `HS256`, set `SUPABASE_JWT_SECRET` in Render.

## 2. Environment Variables
### Render (Backend)
- `GROQ_API_KEY` (required)
- `GROQ_MODEL=openai/gpt-oss-120b`
- `SUPABASE_URL=https://<project-ref>.supabase.co`
- `SUPABASE_PUBLISHABLE_KEY=<publishable-key>`
- `SUPABASE_SECRET_KEY=<server-only-secret-key>` (**NEVER** in Vercel/frontend)
- `SUPABASE_JWT_SECRET` (only if legacy HS256)
- `CORS_ORIGINS=https://<your-vercel-domain>,http://localhost:5173`
- `FRONTEND_URL=https://<your-vercel-domain>`
- `RATE_LIMIT_PER_MIN=30`
- Optional SMTP (for inviting existing registered users by email):
  - `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`, `SMTP_USE_TLS=true`

> No Render persistent disk is needed for the application database anymore — Supabase PostgreSQL is the single active database.

### Vercel (Frontend)
- `VITE_API_URL=https://<your-render-domain>`
- `VITE_SUPABASE_URL=https://<project-ref>.supabase.co`
- `VITE_SUPABASE_PUBLISHABLE_KEY=<publishable-key>` (**publishable key ONLY**)

## 3. Run SQLite → Supabase Migration
From `backend/`:
```bash
# Dry run (read-only)
python scripts/migrate_sqlite_to_supabase.py --dry-run

# Live idempotent import
python scripts/migrate_sqlite_to_supabase.py
```
Keep the SHA-256 verified SQLite backup outside the deployed repository.
All historical SQLite `analysis_results` are imported with `owner_user_id = NULL` and `is_legacy_unowned = true`.
All 18 seeded cases are labeled `is_demo_reference = true` and `data_origin = 'DEMO_SEED_REFERENCE'`.

## 4. Multi-User RLS Verification Checklist (Before Production Traffic)
Create 3 test accounts: **User A** (Family Admin), **User B** (Invited Member), **User C** (Unrelated).
1. User A creates Family A and analyzes a message (sharing enabled).
2. User C attempts to read User A's analysis, alerts, family, and invitations → must return `403`/`404`/empty.
3. User C attempts to insert into `family_members` directly via Supabase client → must fail RLS.
4. User A invites User B by email and/or username; User B explicitly accepts with sharing consent.
5. User B views shared analyses (raw message text hidden unless User A opted into `share_full_message_text`).
6. User B attempts to PATCH/DELETE User A's analysis → must fail RLS (`403`).
7. User B leaves Family A → immediately loses access to Family A history & alerts; User A retains ownership.
8. Expired invitation cannot be accepted; mismatched email cannot accept an email invite; duplicate pending invites return `409`.
