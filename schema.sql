-- GOALTRACKER 2.0 — À exécuter dans Supabase > SQL Editor
-- Active d'abord Email provider et désactive "Confirm email" dans Authentication > Providers > Email.
-- Le pseudo est converti en identifiant email technique non destiné à recevoir des messages.

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  created_at timestamptz not null default now(),
  constraint username_format check (username ~ '^[a-z0-9_-]{3,24}$')
);

create table if not exists public.goals (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 70),
  target numeric not null check (target > 0),
  unit text not null check (char_length(unit) between 1 and 30),
  start_date date not null,
  end_date date not null,
  initial_progress numeric not null default 0 check (initial_progress >= 0),
  created_at timestamptz not null default now(),
  constraint valid_goal_dates check (end_date >= start_date)
);

create table if not exists public.progress_logs (
  id uuid primary key default gen_random_uuid(),
  goal_id uuid not null references public.goals(id) on delete cascade,
  amount numeric not null check (amount > 0),
  log_date date not null,
  created_at timestamptz not null default now(),
  constraint one_log_per_goal_day unique (goal_id, log_date)
);

-- Crée le profil automatiquement lors d'une inscription Supabase Auth.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  chosen_username text;
begin
  chosen_username := lower(coalesce(new.raw_user_meta_data ->> 'username', ''));
  if chosen_username !~ '^[a-z0-9_-]{3,24}$' then
    raise exception 'Nom utilisateur invalide';
  end if;
  insert into public.profiles (id, username)
  values (new.id, chosen_username);
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_goaltracker on auth.users;
create trigger on_auth_user_created_goaltracker
after insert on auth.users
for each row execute procedure public.handle_new_user();

alter table public.profiles enable row level security;
alter table public.goals enable row level security;
alter table public.progress_logs enable row level security;

drop policy if exists "read own profile" on public.profiles;
create policy "read own profile" on public.profiles
for select to authenticated using (id = (select auth.uid()));

drop policy if exists "read own goals" on public.goals;
create policy "read own goals" on public.goals
for select to authenticated using (user_id = (select auth.uid()));

drop policy if exists "insert own goals" on public.goals;
create policy "insert own goals" on public.goals
for insert to authenticated with check (user_id = (select auth.uid()));

drop policy if exists "update own goals" on public.goals;
create policy "update own goals" on public.goals
for update to authenticated using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

drop policy if exists "delete own goals" on public.goals;
create policy "delete own goals" on public.goals
for delete to authenticated using (user_id = (select auth.uid()));

drop policy if exists "read logs for own goals" on public.progress_logs;
create policy "read logs for own goals" on public.progress_logs
for select to authenticated using (
  exists (select 1 from public.goals g
          where g.id = progress_logs.goal_id and g.user_id = (select auth.uid()))
);

drop policy if exists "insert logs for own goals" on public.progress_logs;
create policy "insert logs for own goals" on public.progress_logs
for insert to authenticated with check (
  exists (select 1 from public.goals g
          where g.id = progress_logs.goal_id and g.user_id = (select auth.uid()))
);

drop policy if exists "update logs for own goals" on public.progress_logs;
create policy "update logs for own goals" on public.progress_logs
for update to authenticated using (
  exists (select 1 from public.goals g
          where g.id = progress_logs.goal_id and g.user_id = (select auth.uid()))
) with check (
  exists (select 1 from public.goals g
          where g.id = progress_logs.goal_id and g.user_id = (select auth.uid()))
);

drop policy if exists "delete logs for own goals" on public.progress_logs;
create policy "delete logs for own goals" on public.progress_logs
for delete to authenticated using (
  exists (select 1 from public.goals g
          where g.id = progress_logs.goal_id and g.user_id = (select auth.uid()))
);

-- Ne jamais activer l'accès public aux tables ou exposer la clé service_role.
