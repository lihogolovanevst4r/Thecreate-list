-- Run in the Supabase SQL Editor to enable admin account rename and deletion.
create or replace function public.admin_rename_account(target text, new_name text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  target_id uuid;
  target_role text;
  new_email text;
begin
  if not exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role = 'admin'
      and lower(name) = 'thecreatingguyk'
  ) then
    raise exception 'Only the list owner can rename accounts.';
  end if;

  if new_name is null or new_name !~ '^[A-Za-z0-9_]{3,18}$' then
    raise exception 'Username must be 3-18 letters, numbers, or underscores.';
  end if;
  if lower(new_name) = 'thecreatingguyk' then
    raise exception 'That username is reserved for the list owner.';
  end if;

  select id, role into target_id, target_role
  from public.profiles
  where lower(name) = lower(target)
  for update;
  if target_id is null then
    raise exception 'Account not found.';
  end if;
  if target_role = 'admin' or lower(target) = 'thecreatingguyk' then
    raise exception 'The list owner account cannot be renamed.';
  end if;
  if exists (
    select 1 from public.profiles
    where lower(name) = lower(new_name) and id <> target_id
  ) then
    raise exception 'That username is already taken.';
  end if;

  new_email := lower(new_name) || '@players.lihogolovanevst4r.github.io';
  if exists (
    select 1 from auth.users
    where lower(email) = new_email and id <> target_id
  ) then
    raise exception 'That username is already taken.';
  end if;

  update public.profiles set name = new_name where id = target_id;
  update auth.users
  set email = new_email,
      raw_user_meta_data = jsonb_set(
        coalesce(raw_user_meta_data, '{}'::jsonb),
        '{nickname}',
        to_jsonb(new_name),
        true
      )
  where id = target_id;
end;
$$;

create or replace function public.admin_delete_account(target text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  target_id uuid;
  target_role text;
begin
  if not exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role = 'admin'
      and lower(name) = 'thecreatingguyk'
  ) then
    raise exception 'Only the list owner can delete accounts.';
  end if;

  select id, role into target_id, target_role
  from public.profiles
  where lower(name) = lower(target)
  for update;
  if target_id is null then
    raise exception 'Account not found.';
  end if;
  if target_role = 'admin' or lower(target) = 'thecreatingguyk' then
    raise exception 'The list owner account cannot be deleted.';
  end if;

  delete from public.completions c
  where c.owner = target_id
     or c.data ->> 'level' in (
       select l.uid::text from public.levels l where l.owner = target_id
     );
  delete from public.levels where owner = target_id;
  delete from auth.users where id = target_id;
end;
$$;

revoke all on function public.admin_rename_account(text, text) from public, anon, authenticated;
revoke all on function public.admin_delete_account(text) from public, anon, authenticated;
grant execute on function public.admin_rename_account(text, text) to authenticated;
grant execute on function public.admin_delete_account(text) to authenticated;
