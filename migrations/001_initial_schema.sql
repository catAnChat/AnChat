create table if not exists public.app_users (
  id uuid primary key default gen_random_uuid(),
  email text not null,
  username text not null
    check (username ~ '^[a-z0-9_]{3,24}$' and username <> 'everyone'),
  display_name text not null
    check (char_length(btrim(display_name)) between 2 and 40),
  password_hash text not null,
  created_at timestamptz not null default now()
);

create unique index if not exists app_users_email_lower_key
  on public.app_users (lower(email));
create unique index if not exists app_users_username_lower_key
  on public.app_users (lower(username));

create table if not exists public.profiles (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null unique references public.app_users (id) on delete cascade,
  public_id uuid not null unique default gen_random_uuid(),
  handle text not null unique
    check (handle ~ '^[a-z0-9_]{3,24}$' and handle <> 'everyone'),
  display_name text not null
    check (char_length(btrim(display_name)) between 2 and 40),
  created_at timestamptz not null default now()
);

create table if not exists public.questions (
  id uuid primary key default gen_random_uuid(),
  target_profile_id uuid references public.profiles (id) on delete cascade,
  asker_profile_id uuid references public.profiles (id) on delete set null,
  asker_user_id uuid references public.app_users (id) on delete set null,
  body text not null
    check (char_length(btrim(body)) between 3 and 500),
  created_at timestamptz not null default now()
);

create index if not exists questions_created_at_idx
  on public.questions (created_at desc);
create index if not exists questions_target_created_at_idx
  on public.questions (target_profile_id, created_at desc);
create index if not exists questions_asker_created_at_idx
  on public.questions (asker_user_id, created_at desc);

create table if not exists public.answers (
  id uuid primary key default gen_random_uuid(),
  question_id uuid not null unique references public.questions (id) on delete cascade,
  body text not null check (char_length(btrim(body)) between 1 and 2000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  recipient_id uuid not null references public.app_users (id) on delete cascade,
  question_id uuid not null references public.questions (id) on delete cascade,
  kind text not null check (kind in ('new_question', 'answer')),
  created_at timestamptz not null default now(),
  read_at timestamptz,
  email_status text not null default 'pending'
    check (email_status in ('pending', 'sending', 'sent', 'failed')),
  email_started_at timestamptz,
  email_sent_at timestamptz,
  unique (recipient_id, question_id, kind)
);

create index if not exists notifications_recipient_created_idx
  on public.notifications (recipient_id, created_at desc);
create index if not exists notifications_pending_email_idx
  on public.notifications (created_at)
  where email_status = 'pending';

create table if not exists public.api_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.app_users (id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);

create index if not exists api_sessions_user_id_idx
  on public.api_sessions (user_id, expires_at desc)
  where revoked_at is null;

create table if not exists public.api_rate_limits (
  key_hash text primary key,
  window_started_at timestamptz not null,
  request_count integer not null check (request_count > 0)
);

create or replace function public.consume_api_rate_limit(
  p_key_hash text,
  p_window interval
)
returns integer
language plpgsql
as $$
declare
  v_count integer;
begin
  insert into public.api_rate_limits (key_hash, window_started_at, request_count)
  values (p_key_hash, now(), 1)
  on conflict (key_hash) do update
  set request_count = case
        when api_rate_limits.window_started_at < now() - p_window then 1
        else api_rate_limits.request_count + 1
      end,
      window_started_at = case
        when api_rate_limits.window_started_at < now() - p_window then now()
        else api_rate_limits.window_started_at
      end
  returning request_count into v_count;

  return v_count;
end;
$$;

create or replace function public.notify_profile_owner_of_question()
returns trigger
language plpgsql
as $$
begin
  insert into public.notifications (recipient_id, question_id, kind)
  select profile.owner_id, new.id, 'new_question'
  from public.profiles as profile
  where profile.id = new.target_profile_id
    and (new.asker_user_id is null or profile.owner_id <> new.asker_user_id)
    and not exists (
      select 1
      from public.profiles as asker
      where asker.id = new.asker_profile_id
        and asker.owner_id = profile.owner_id
    )
  on conflict (recipient_id, question_id, kind) do nothing;
  return new;
end;
$$;

drop trigger if exists notify_profile_owner_of_question on public.questions;
create trigger notify_profile_owner_of_question
  after insert on public.questions
  for each row execute function public.notify_profile_owner_of_question();

create or replace function public.notify_asker_of_answer()
returns trigger
language plpgsql
as $$
begin
  insert into public.notifications (recipient_id, question_id, kind)
  select question.asker_user_id, question.id, 'answer'
  from public.questions as question
  join public.profiles as owner on owner.id = question.target_profile_id
  where question.id = new.question_id
    and question.asker_user_id is not null
    and question.asker_user_id <> owner.owner_id
  on conflict (recipient_id, question_id, kind) do nothing;
  return new;
end;
$$;

drop trigger if exists notify_asker_of_answer on public.answers;
create trigger notify_asker_of_answer
  after insert on public.answers
  for each row execute function public.notify_asker_of_answer();

create or replace function public.broadcast_question_update()
returns trigger
language plpgsql
as $$
declare
  v_profile_id uuid;
  v_public_id uuid;
begin
  if tg_op = 'DELETE' then
    v_profile_id := old.target_profile_id;
  else
    v_profile_id := new.target_profile_id;
  end if;

  select public_id into v_public_id
  from public.profiles
  where id = v_profile_id;

  if v_public_id is not null then
    perform pg_notify(
      'app_events',
      json_build_object('type', 'profile_updated', 'profile_id', v_public_id)::text
    );
  end if;
  return null;
end;
$$;

drop trigger if exists broadcast_question_update on public.questions;
create trigger broadcast_question_update
  after insert or update or delete on public.questions
  for each row execute function public.broadcast_question_update();

create or replace function public.broadcast_answer_update()
returns trigger
language plpgsql
as $$
declare
  v_question_id uuid;
  v_public_id uuid;
begin
  if tg_op = 'DELETE' then
    v_question_id := old.question_id;
  else
    v_question_id := new.question_id;
  end if;

  select profile.public_id into v_public_id
  from public.questions as question
  join public.profiles as profile on profile.id = question.target_profile_id
  where question.id = v_question_id;

  if v_public_id is not null then
    perform pg_notify(
      'app_events',
      json_build_object('type', 'profile_updated', 'profile_id', v_public_id)::text
    );
  end if;
  return null;
end;
$$;

drop trigger if exists broadcast_answer_update on public.answers;
create trigger broadcast_answer_update
  after insert or update or delete on public.answers
  for each row execute function public.broadcast_answer_update();

create or replace function public.broadcast_notification()
returns trigger
language plpgsql
as $$
declare
  v_recipient_id uuid;
begin
  if tg_op = 'DELETE' then
    v_recipient_id := old.recipient_id;
  else
    v_recipient_id := new.recipient_id;
  end if;

  perform pg_notify(
    'app_events',
    json_build_object('type', 'notification', 'user_id', v_recipient_id)::text
  );
  return null;
end;
$$;

drop trigger if exists broadcast_notification on public.notifications;
create trigger broadcast_notification
  after insert or delete on public.notifications
  for each row execute function public.broadcast_notification();

create or replace function public.purge_expired_question_content()
returns void
language plpgsql
as $$
begin
  delete from public.questions
  where created_at < now() - interval '2 months';

  delete from public.api_rate_limits
  where window_started_at < now() - interval '1 day';

  delete from public.api_sessions
  where expires_at < now()
     or revoked_at < now() - interval '1 day';
end;
$$;
