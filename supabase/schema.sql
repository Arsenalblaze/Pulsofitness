create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null,
  name text not null,
  phone text not null default '',
  role text not null default 'client'
    check (role in ('client', 'admin', 'superadmin')),
  policy_accepted boolean not null default false,
  rules_seen boolean not null default false,
  onboarded boolean not null default false,
  share_progress boolean not null default false,
  blocked_at timestamptz,
  block_reason text not null default '',
  blocked_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.profiles
  add column if not exists share_progress boolean not null default false;
alter table public.profiles
  add column if not exists rules_seen boolean not null default false;
alter table public.profiles
  add column if not exists blocked_at timestamptz;
alter table public.profiles
  add column if not exists block_reason text not null default '';
alter table public.profiles
  add column if not exists blocked_by uuid references public.profiles (id) on delete set null;

create table if not exists public.gym_content (
  id smallint primary key default 1 check (id = 1),
  data jsonb not null,
  updated_by uuid references public.profiles (id) on delete set null,
  updated_at timestamptz not null default now()
);

create table if not exists public.member_records (
  owner_id uuid not null references public.profiles (id) on delete cascade,
  record_type text not null check (
    record_type in ('bookings', 'progress', 'messages', 'complaints', 'notifications')
  ),
  record_id text not null,
  payload jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (owner_id, record_type, record_id)
);

create table if not exists public.direct_messages (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references public.profiles (id) on delete cascade,
  recipient_id uuid not null references public.profiles (id) on delete cascade,
  body text not null check (char_length(trim(body)) between 1 and 2000),
  created_at timestamptz not null default now(),
  read_at timestamptz,
  check (sender_id <> recipient_id)
);

create index if not exists direct_messages_sender_created_idx
  on public.direct_messages (sender_id, created_at desc);
create index if not exists direct_messages_recipient_created_idx
  on public.direct_messages (recipient_id, created_at desc);

create or replace function public.create_profile_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, name, phone)
  values (
    new.id,
    new.email,
    coalesce(nullif(new.raw_user_meta_data ->> 'name', ''), split_part(new.email, '@', 1)),
    coalesce(new.raw_user_meta_data ->> 'phone', '')
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.create_profile_for_new_user();

create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists profiles_set_updated_at on public.profiles;
create trigger profiles_set_updated_at
  before update on public.profiles
  for each row execute procedure public.set_updated_at();

drop trigger if exists gym_content_set_updated_at on public.gym_content;
create trigger gym_content_set_updated_at
  before update on public.gym_content
  for each row execute procedure public.set_updated_at();

drop trigger if exists member_records_set_updated_at on public.member_records;
create trigger member_records_set_updated_at
  before update on public.member_records
  for each row execute procedure public.set_updated_at();

alter table public.profiles enable row level security;
alter table public.gym_content enable row level security;
alter table public.member_records enable row level security;
alter table public.direct_messages enable row level security;

drop policy if exists "Users can read their own profile" on public.profiles;
create policy "Users can read their own profile"
  on public.profiles for select to authenticated
  using (id = (select auth.uid()));

drop policy if exists "Users can update their own client profile" on public.profiles;
create policy "Users can update their own client profile"
  on public.profiles for update to authenticated
  using (id = (select auth.uid()) and role = 'client')
  with check (id = (select auth.uid()) and role = 'client');

drop policy if exists "Gym content is publicly readable" on public.gym_content;
create policy "Gym content is publicly readable"
  on public.gym_content for select to anon, authenticated
  using (true);

drop policy if exists "Admins can write gym content" on public.gym_content;
create policy "Admins can write gym content"
  on public.gym_content for all to authenticated
  using (
    exists (
      select 1 from public.profiles
      where profiles.id = (select auth.uid())
        and profiles.role in ('admin', 'superadmin')
    )
  )
  with check (
    exists (
      select 1 from public.profiles
      where profiles.id = (select auth.uid())
        and profiles.role in ('admin', 'superadmin')
    )
  );

drop policy if exists "Members can read their own records" on public.member_records;
create policy "Members can read their own records"
  on public.member_records for select to authenticated
  using (owner_id = (select auth.uid()));

drop policy if exists "Members can read their direct messages" on public.direct_messages;
create policy "Members can read their direct messages"
  on public.direct_messages for select to authenticated
  using (sender_id = (select auth.uid()) or recipient_id = (select auth.uid()));

drop policy if exists "Members can send direct messages" on public.direct_messages;
create policy "Members can send direct messages"
  on public.direct_messages for insert to authenticated
  with check (sender_id = (select auth.uid()));

grant select on public.profiles to authenticated;
grant update (name, phone, policy_accepted, rules_seen, onboarded, share_progress) on public.profiles to authenticated;
grant select on public.gym_content to anon, authenticated;
grant insert, update on public.gym_content to authenticated;
grant select on public.member_records to authenticated;
grant select, update on public.profiles to service_role;
grant select, insert, update on public.gym_content to service_role;
grant select, insert, update on public.member_records to service_role;
grant select, insert on public.direct_messages to authenticated;
grant select, insert, update on public.direct_messages to service_role;

-- Promote a registered user by setting role to 'admin' or 'superadmin'
-- from the Supabase SQL Editor after verifying their identity.
