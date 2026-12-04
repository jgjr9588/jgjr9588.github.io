-- PACEiD database foundation
-- Apply this in the Supabase SQL Editor for a new project.
-- Public profile data is readable by anyone; private connection data is limited to participants.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique,
  display_name text not null default 'Runner',
  location text,
  bio text,
  avatar_url text,
  interests text[] not null default '{}',
  instagram_url text,
  strava_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint username_format check (
    username is null or username ~ '^[a-z0-9_]{3,24}$'
  )
);

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists profiles_set_updated_at on public.profiles;
create trigger profiles_set_updated_at
before update on public.profiles
for each row execute function public.set_updated_at();

-- Create a starter profile automatically whenever someone signs up.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name)
  values (
    new.id,
    coalesce(nullif(new.raw_user_meta_data ->> 'display_name', ''), 'Runner')
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

create table if not exists public.connections (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'pending'
    check (status in ('pending', 'accepted', 'declined')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  accepted_at timestamptz,
  constraint connections_not_self check (requester_id <> recipient_id)
);

-- Prevent duplicate requests in either direction between the same two runners.
create unique index if not exists connections_unique_pair
on public.connections (
  least(requester_id, recipient_id),
  greatest(requester_id, recipient_id)
);

drop trigger if exists connections_set_updated_at on public.connections;
create trigger connections_set_updated_at
before update on public.connections
for each row execute function public.set_updated_at();

create table if not exists public.connection_events (
  id uuid primary key default gen_random_uuid(),
  connection_id uuid not null references public.connections(id) on delete cascade,
  created_by uuid not null references public.profiles(id) on delete cascade,
  event_name text not null,
  event_date date,
  location text,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.connections enable row level security;
alter table public.connection_events enable row level security;

-- Runner profiles are intentionally public so a QR code can open a profile.
drop policy if exists "Profiles are publicly readable" on public.profiles;
create policy "Profiles are publicly readable"
on public.profiles for select
to anon, authenticated
using (true);

drop policy if exists "Runners can create their own profile" on public.profiles;
create policy "Runners can create their own profile"
on public.profiles for insert
to authenticated
with check (auth.uid() = id);

drop policy if exists "Runners can update their own profile" on public.profiles;
create policy "Runners can update their own profile"
on public.profiles for update
to authenticated
using (auth.uid() = id)
with check (auth.uid() = id);

-- Only the two runners involved can see a connection.
drop policy if exists "Participants can view their connections" on public.connections;
create policy "Participants can view their connections"
on public.connections for select
to authenticated
using (auth.uid() = requester_id or auth.uid() = recipient_id);

drop policy if exists "Runners can send connection requests" on public.connections;
create policy "Runners can send connection requests"
on public.connections for insert
to authenticated
with check (
  auth.uid() = requester_id
  and requester_id <> recipient_id
  and status = 'pending'
);

-- Only the recipient can accept or decline a pending request.
drop policy if exists "Recipients can respond to requests" on public.connections;
create policy "Recipients can respond to requests"
on public.connections for update
to authenticated
using (auth.uid() = recipient_id and status = 'pending')
with check (
  auth.uid() = recipient_id
  and status in ('accepted', 'declined')
);

-- The sender can withdraw a request while it is still pending.
drop policy if exists "Senders can withdraw pending requests" on public.connections;
create policy "Senders can withdraw pending requests"
on public.connections for delete
to authenticated
using (auth.uid() = requester_id and status = 'pending');

-- "Where We Met" notes are visible only to accepted connection participants.
drop policy if exists "Accepted connection participants can view event notes" on public.connection_events;
create policy "Accepted connection participants can view event notes"
on public.connection_events for select
to authenticated
using (
  exists (
    select 1
    from public.connections c
    where c.id = connection_events.connection_id
      and c.status = 'accepted'
      and (auth.uid() = c.requester_id or auth.uid() = c.recipient_id)
  )
);

drop policy if exists "Accepted connection participants can add event notes" on public.connection_events;
create policy "Accepted connection participants can add event notes"
on public.connection_events for insert
to authenticated
with check (
  auth.uid() = created_by
  and exists (
    select 1
    from public.connections c
    where c.id = connection_events.connection_id
      and c.status = 'accepted'
      and (auth.uid() = c.requester_id or auth.uid() = c.recipient_id)
  )
);

drop policy if exists "Authors can edit their event notes" on public.connection_events;
create policy "Authors can edit their event notes"
on public.connection_events for update
to authenticated
using (auth.uid() = created_by)
with check (auth.uid() = created_by);

drop policy if exists "Authors can delete their event notes" on public.connection_events;
create policy "Authors can delete their event notes"
on public.connection_events for delete
to authenticated
using (auth.uid() = created_by);
