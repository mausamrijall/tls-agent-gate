-- Supabase schema for the showcase provider's tool-call log.
-- Run this in the Supabase SQL editor once (or apply via migrations).

create table if not exists public.toolcalls (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  caller_domain text,
  identity text,
  capability text not null,
  kid text,
  auth_method text,
  tier integer not null default 1,
  delegated boolean not null default false,
  decision text not null default 'allowed',
  executed boolean not null default true
);

alter table public.toolcalls enable row level security;

-- Anonymous app access (insert + select) so the serverless functions can use
-- the anon key. Tighten these for production.
create policy "toolcalls_anon_insert"
  on public.toolcalls
  for insert
  to anon
  with check (true);

create policy "toolcalls_anon_select"
  on public.toolcalls
  for select
  to anon
  using (true);

-- Consent challenge context (persistent across serverless instances).
create table if not exists public.consent_challenges (
  challenge_id text primary key,
  created_at timestamptz not null default now(),
  capability text not null,
  agent_id text not null,
  payload_sha256 text not null default '',
  summary text
);

alter table public.consent_challenges enable row level security;

create policy "consent_challenges_anon_insert"
  on public.consent_challenges
  for insert
  to anon
  with check (true);

create policy "consent_challenges_anon_select"
  on public.consent_challenges
  for select
  to anon
  using (true);
