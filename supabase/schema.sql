create table if not exists public.profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  nickname text not null default '',
  role text not null default 'player'
    check (role in ('player', 'helper', 'mod', 'developer', 'admin', 'owner')),
  created_at timestamptz not null default now()
);

create table if not exists public.announcements (
  id bigint generated always as identity primary key,
  title text not null check (char_length(title) between 1 and 120),
  body text not null check (char_length(body) between 1 and 2000),
  published boolean not null default true,
  created_by uuid not null references auth.users (id),
  created_at timestamptz not null default now()
);

create table if not exists public.support_tickets (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  subject text not null check (char_length(subject) between 1 and 120),
  message text not null check (char_length(message) between 1 and 2000),
  status text not null default 'open' check (status in ('open', 'closed')),
  created_at timestamptz not null default now()
);

create table if not exists public.ticket_replies (
  id bigint generated always as identity primary key,
  ticket_id bigint not null references public.support_tickets (id) on delete cascade,
  author_id uuid not null references auth.users (id),
  message text not null check (char_length(message) between 1 and 2000),
  created_at timestamptz not null default now()
);

create table if not exists public.moderation_logs (
  id bigint generated always as identity primary key,
  target_user_id text not null check (char_length(target_user_id) between 1 and 64),
  action text not null check (action in ('warn', 'mute', 'kick', 'ban')),
  reason text not null check (char_length(reason) between 1 and 1000),
  created_by uuid not null references auth.users (id),
  created_at timestamptz not null default now()
);

create table if not exists public.server_status (
  id smallint primary key check (id = 1),
  name text not null default 'Horizon · עולם ראשי',
  status text not null default 'מתוכנן'
    check (status in ('פעיל', 'תחזוקה', 'מתוכנן')),
  exp_rate text not null default 'x150',
  drop_rate text not null default '40%',
  updated_at timestamptz not null default now()
);

create table if not exists public.user_presence (
  user_id uuid primary key references auth.users (id) on delete cascade,
  nickname text not null default '',
  last_seen timestamptz not null default now()
);

insert into public.server_status (id)
values (1)
on conflict (id) do nothing;

create or replace function public.role_rank(role_name text)
returns integer
language sql
immutable
set search_path = pg_catalog
as $$
  select case role_name
    when 'player' then 0
    when 'helper' then 1
    when 'mod' then 2
    when 'developer' then 3
    when 'admin' then 4
    when 'owner' then 5
    else -1
  end;
$$;

create or replace function public.has_role(minimum_role text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select coalesce((
    select public.role_rank(p.role) >= public.role_rank(minimum_role)
    from public.profiles as p
    where p.user_id = auth.uid()
  ), false);
$$;

revoke all on function public.role_rank(text) from public;
revoke all on function public.has_role(text) from public;
grant execute on function public.role_rank(text) to anon, authenticated;
grant execute on function public.has_role(text) to anon, authenticated;

create or replace function public.touch_presence()
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  insert into public.user_presence (user_id, nickname, last_seen)
  select p.user_id, p.nickname, now()
  from public.profiles as p
  where p.user_id = auth.uid()
  on conflict (user_id)
  do update set nickname = excluded.nickname, last_seen = now();

  if not found then
    raise exception 'User profile not found';
  end if;
end;
$$;

create or replace function public.clear_presence()
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if auth.uid() is not null then
    delete from public.user_presence where user_id = auth.uid();
  end if;
end;
$$;

create or replace function public.get_online_count()
returns integer
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select count(*)::integer
  from public.user_presence
  where last_seen > now() - interval '90 seconds';
$$;

revoke all on function public.touch_presence() from public;
revoke all on function public.clear_presence() from public;
revoke all on function public.get_online_count() from public;
grant execute on function public.touch_presence() to authenticated;
grant execute on function public.clear_presence() to authenticated;
grant execute on function public.get_online_count() to anon, authenticated;

create or replace function public.create_profile_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  insert into public.profiles (user_id, nickname)
  values (
    new.id,
    left(coalesce(new.raw_user_meta_data ->> 'nickname', ''), 20)
  );
  return new;
end;
$$;

drop trigger if exists create_profile_after_signup on auth.users;
create trigger create_profile_after_signup
  after insert on auth.users
  for each row execute function public.create_profile_for_new_user();

create or replace function public.set_user_role(target_user uuid, target_role text)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  current_target_role text;
begin
  if target_user = auth.uid() then
    raise exception 'Changing your own role is not allowed';
  end if;

  if target_role not in ('player', 'helper', 'mod', 'developer', 'admin') then
    raise exception 'Invalid target role';
  end if;

  select p.role into current_target_role
  from public.profiles as p
  where p.user_id = target_user;

  if not found then
    raise exception 'User profile not found';
  end if;

  if current_target_role = 'owner' then
    raise exception 'Owner role cannot be changed here';
  end if;

  if public.has_role('owner') then
    null;
  elsif public.has_role('admin')
        and target_role in ('helper', 'mod', 'developer')
        and public.role_rank(current_target_role) < public.role_rank('admin') then
    null;
  else
    raise exception 'Insufficient permission to change this role';
  end if;

  update public.profiles
  set role = target_role
  where user_id = target_user;
end;
$$;

revoke all on function public.set_user_role(uuid, text) from public;
grant execute on function public.set_user_role(uuid, text) to authenticated;

alter table public.profiles enable row level security;
alter table public.announcements enable row level security;
alter table public.support_tickets enable row level security;
alter table public.ticket_replies enable row level security;
alter table public.moderation_logs enable row level security;
alter table public.server_status enable row level security;
alter table public.user_presence enable row level security;

revoke all on public.profiles, public.announcements, public.support_tickets,
  public.ticket_replies, public.moderation_logs, public.server_status,
  public.user_presence
  from anon, authenticated;

grant select on public.profiles to authenticated;
grant update (nickname) on public.profiles to authenticated;

grant select on public.announcements to anon, authenticated;
grant insert, update, delete on public.announcements to authenticated;
grant usage, select on sequence public.announcements_id_seq to authenticated;

grant select, insert on public.support_tickets to authenticated;
grant update (status) on public.support_tickets to authenticated;
grant usage, select on sequence public.support_tickets_id_seq to authenticated;

grant select, insert on public.ticket_replies to authenticated;
grant usage, select on sequence public.ticket_replies_id_seq to authenticated;

grant select, insert on public.moderation_logs to authenticated;
grant usage, select on sequence public.moderation_logs_id_seq to authenticated;

grant select on public.server_status to anon, authenticated;
grant update (name, status, exp_rate, drop_rate, updated_at)
  on public.server_status to authenticated;

grant select on public.user_presence to authenticated;

drop policy if exists "profiles: own or staff read" on public.profiles;
create policy "profiles: own or admins read"
  on public.profiles for select to authenticated
  using (user_id = auth.uid() or public.has_role('admin'));

drop policy if exists "profiles: own nickname update" on public.profiles;
create policy "profiles: own nickname update"
  on public.profiles for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());

drop policy if exists "announcements: public published read" on public.announcements;
create policy "announcements: public published read"
  on public.announcements for select to anon, authenticated
  using (published or public.has_role('developer'));

drop policy if exists "announcements: staff create" on public.announcements;
create policy "announcements: staff create"
  on public.announcements for insert to authenticated
  with check (public.has_role('developer') and created_by = auth.uid());

drop policy if exists "announcements: staff update" on public.announcements;
create policy "announcements: staff update"
  on public.announcements for update to authenticated
  using (public.has_role('developer'))
  with check (public.has_role('developer'));

drop policy if exists "announcements: staff delete" on public.announcements;
create policy "announcements: staff delete"
  on public.announcements for delete to authenticated
  using (public.has_role('developer'));

drop policy if exists "tickets: owner or helpers read" on public.support_tickets;
create policy "tickets: owner or helpers read"
  on public.support_tickets for select to authenticated
  using (user_id = auth.uid() or public.has_role('helper'));

drop policy if exists "tickets: create own" on public.support_tickets;
create policy "tickets: create own"
  on public.support_tickets for insert to authenticated
  with check (user_id = auth.uid());

drop policy if exists "tickets: helpers update status" on public.support_tickets;
create policy "tickets: helpers update status"
  on public.support_tickets for update to authenticated
  using (public.has_role('helper'))
  with check (public.has_role('helper'));

drop policy if exists "replies: ticket owner or helpers read" on public.ticket_replies;
create policy "replies: ticket owner or helpers read"
  on public.ticket_replies for select to authenticated
  using (
    public.has_role('helper') or exists (
      select 1 from public.support_tickets as t
      where t.id = ticket_id and t.user_id = auth.uid()
    )
  );

drop policy if exists "replies: ticket owner or helpers create" on public.ticket_replies;
create policy "replies: ticket owner or helpers create"
  on public.ticket_replies for insert to authenticated
  with check (
    author_id = auth.uid() and exists (
      select 1 from public.support_tickets as t
      where t.id = ticket_id
        and t.status = 'open'
        and (t.user_id = auth.uid() or public.has_role('helper'))
    )
  );

drop policy if exists "moderation: mods read logs" on public.moderation_logs;
create policy "moderation: mods read logs"
  on public.moderation_logs for select to authenticated
  using (public.has_role('mod'));

drop policy if exists "moderation: mods create logs" on public.moderation_logs;
create policy "moderation: mods create logs"
  on public.moderation_logs for insert to authenticated
  with check (public.has_role('mod') and created_by = auth.uid());

drop policy if exists "servers: public read" on public.server_status;
create policy "servers: public read"
  on public.server_status for select to anon, authenticated
  using (true);

drop policy if exists "servers: developers update" on public.server_status;
create policy "servers: developers update"
  on public.server_status for update to authenticated
  using (public.has_role('developer'))
  with check (public.has_role('developer'));

drop policy if exists "presence: admins read" on public.user_presence;
create policy "presence: admins read"
  on public.user_presence for select to authenticated
  using (public.has_role('admin'));
