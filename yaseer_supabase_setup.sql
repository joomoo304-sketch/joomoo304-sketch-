-- YASEER cloud schema v2. Run the whole script in Supabase SQL Editor.
-- Safe to rerun: policies, triggers and functions are recreated.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  full_name text not null default '',
  role text not null default 'student' check (role in ('admin','teacher','student')),
  status text not null default 'active' check (status in ('active','pending','suspended')),
  grade text,
  subject text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.profiles add column if not exists email text;

create table if not exists public.teacher_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references auth.users(id) on delete cascade,
  full_name text not null,
  subject text not null,
  grades text not null default '',
  bio text not null default '',
  status text not null default 'pending' check (status in ('pending','accepted','rejected')),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz
);

create table if not exists public.content (
  id uuid primary key default gen_random_uuid(),
  teacher_id uuid references public.profiles(id) on delete set null,
  title text not null,
  description text not null default '',
  content_type text not null check (content_type in ('video','pdf','quiz')),
  subject text not null,
  grade text not null,
  access text not null default 'free' check (access in ('free','premium')),
  video_url text,
  storage_path text,
  file_name text,
  questions jsonb not null default '[]'::jsonb,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.activation_codes (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  content_id uuid references public.content(id) on delete cascade,
  max_uses integer not null default 1 check (max_uses > 0),
  used_count integer not null default 0 check (used_count >= 0),
  active boolean not null default true,
  expires_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.activation_codes add column if not exists used_count integer not null default 0;

create table if not exists public.content_access (
  user_id uuid not null references public.profiles(id) on delete cascade,
  content_id uuid not null references public.content(id) on delete cascade,
  granted_at timestamptz not null default now(),
  primary key (user_id, content_id)
);

create index if not exists content_teacher_id_idx on public.content(teacher_id);
create index if not exists content_grade_subject_idx on public.content(grade, subject);
create index if not exists teacher_requests_status_idx on public.teacher_requests(status);
create index if not exists content_access_user_idx on public.content_access(user_id);

-- New Auth users get a profile. Teacher applications are created server-side,
-- so they work even when email confirmation means there is no active browser session.
create or replace function public.yaseer_handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare v_type text; v_name text;
begin
  v_type := coalesce(new.raw_user_meta_data ->> 'account_type','student');
  v_name := coalesce(new.raw_user_meta_data ->> 'full_name','');
  insert into public.profiles(id,email,full_name,role,status,grade,subject)
  values(new.id,new.email,v_name,'student',case when v_type='teacher' then 'pending' else 'active' end,
         new.raw_user_meta_data ->> 'grade',new.raw_user_meta_data ->> 'subject')
  on conflict(id) do update set email=excluded.email, full_name=excluded.full_name;
  if v_type='teacher' then
    insert into public.teacher_requests(user_id,full_name,subject,grades,bio,status)
    values(new.id,v_name,coalesce(new.raw_user_meta_data ->> 'subject',''),
           coalesce(new.raw_user_meta_data ->> 'grades',''),coalesce(new.raw_user_meta_data ->> 'bio',''),'pending')
    on conflict(user_id) do nothing;
  end if;
  return new;
end; $$;
drop trigger if exists on_auth_user_created_yaseer on auth.users;
create trigger on_auth_user_created_yaseer after insert on auth.users
for each row execute procedure public.yaseer_handle_new_user();

-- Backfill Auth users that existed before this script was installed.
insert into public.profiles(id,email,full_name,role,status,grade,subject)
select u.id,u.email,coalesce(u.raw_user_meta_data->>'full_name',''),'student',
       case when coalesce(u.raw_user_meta_data->>'account_type','student')='teacher' then 'pending' else 'active' end,
       u.raw_user_meta_data->>'grade',u.raw_user_meta_data->>'subject'
from auth.users u on conflict(id) do update set email=excluded.email, full_name=case when public.profiles.full_name='' then excluded.full_name else public.profiles.full_name end;
insert into public.teacher_requests(user_id,full_name,subject,grades,bio,status)
select u.id,coalesce(u.raw_user_meta_data->>'full_name',''),
       coalesce(u.raw_user_meta_data->>'subject',''),coalesce(u.raw_user_meta_data->>'grades',''),
       coalesce(u.raw_user_meta_data->>'bio',''),'pending'
from auth.users u where coalesce(u.raw_user_meta_data->>'account_type','')='teacher'
on conflict(user_id) do nothing;

create or replace function public.yaseer_is_admin()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.role='admin' and p.status='active');
$$;
create or replace function public.yaseer_is_active_teacher()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.role='teacher' and p.status='active');
$$;
create or replace function public.yaseer_is_active_user()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.status='active');
$$;

alter table public.profiles enable row level security;
alter table public.teacher_requests enable row level security;
alter table public.content enable row level security;
alter table public.activation_codes enable row level security;
alter table public.content_access enable row level security;
grant usage on schema public to authenticated;
grant select,insert,update,delete on public.profiles to authenticated;
grant select,insert,update,delete on public.teacher_requests to authenticated;
grant select,insert,update,delete on public.content to authenticated;
grant select,insert,update,delete on public.activation_codes to authenticated;
grant select,insert,update,delete on public.content_access to authenticated;

drop policy if exists profiles_read_self_or_admin on public.profiles;
create policy profiles_read_self_or_admin on public.profiles for select to authenticated
using(id=(select auth.uid()) or public.yaseer_is_admin());
drop policy if exists profiles_admin_update on public.profiles;
create policy profiles_admin_update on public.profiles for update to authenticated
using(public.yaseer_is_admin()) with check(public.yaseer_is_admin());
drop policy if exists profiles_admin_insert on public.profiles;
create policy profiles_admin_insert on public.profiles for insert to authenticated
with check(public.yaseer_is_admin());

drop policy if exists teacher_requests_insert_self on public.teacher_requests;
create policy teacher_requests_insert_self on public.teacher_requests for insert to authenticated
with check(user_id=(select auth.uid()) and status='pending');
drop policy if exists teacher_requests_read_self_or_admin on public.teacher_requests;
create policy teacher_requests_read_self_or_admin on public.teacher_requests for select to authenticated
using(user_id=(select auth.uid()) or public.yaseer_is_admin());
drop policy if exists teacher_requests_admin_update on public.teacher_requests;
create policy teacher_requests_admin_update on public.teacher_requests for update to authenticated
using(public.yaseer_is_admin()) with check(public.yaseer_is_admin());

drop policy if exists content_read_active on public.content;
create policy content_read_active on public.content for select to authenticated
using(public.yaseer_is_admin() or (teacher_id=(select auth.uid()) and public.yaseer_is_active_user()) or (active=true and public.yaseer_is_active_user() and (access='free' or exists(select 1 from public.content_access a where a.user_id=(select auth.uid()) and a.content_id=id))));
drop policy if exists content_insert_teacher_or_admin on public.content;
create policy content_insert_teacher_or_admin on public.content for insert to authenticated
with check(public.yaseer_is_admin() or (public.yaseer_is_active_teacher() and teacher_id=(select auth.uid())));
drop policy if exists content_update_teacher_or_admin on public.content;
create policy content_update_teacher_or_admin on public.content for update to authenticated
using(public.yaseer_is_admin() or (public.yaseer_is_active_teacher() and teacher_id=(select auth.uid())))
with check(public.yaseer_is_admin() or (public.yaseer_is_active_teacher() and teacher_id=(select auth.uid())));
drop policy if exists content_delete_teacher_or_admin on public.content;
create policy content_delete_teacher_or_admin on public.content for delete to authenticated
using(public.yaseer_is_admin() or (public.yaseer_is_active_teacher() and teacher_id=(select auth.uid())));

drop policy if exists codes_admin_all on public.activation_codes;
create policy codes_admin_all on public.activation_codes for all to authenticated
using(public.yaseer_is_admin()) with check(public.yaseer_is_admin());
drop policy if exists access_read_own_or_admin on public.content_access;
create policy access_read_own_or_admin on public.content_access for select to authenticated
using(user_id=(select auth.uid()) or public.yaseer_is_admin());
drop policy if exists access_admin_all on public.content_access;
create policy access_admin_all on public.content_access for all to authenticated
using(public.yaseer_is_admin()) with check(public.yaseer_is_admin());

create table if not exists public.activation_code_redemptions (
  code_id uuid not null references public.activation_codes(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  redeemed_at timestamptz not null default now(),
  primary key(code_id,user_id)
);
alter table public.activation_code_redemptions enable row level security;
drop policy if exists code_redemptions_admin_read on public.activation_code_redemptions;
create policy code_redemptions_admin_read on public.activation_code_redemptions for select to authenticated using(public.yaseer_is_admin());
grant select on public.activation_code_redemptions to authenticated;

-- Migrate usage counters from the earlier used_by array schema, if present.
do $$ begin
  if exists(select 1 from information_schema.columns where table_schema='public' and table_name='activation_codes' and column_name='used_by') then
    execute 'update public.activation_codes set used_count=greatest(used_count,coalesce(cardinality(used_by),0))';
    execute 'insert into public.activation_code_redemptions(code_id,user_id) select id, unnest(used_by) from public.activation_codes on conflict do nothing';
  end if;
end $$;

-- Atomic teacher approval/rejection. Only an active admin can call this function.
create or replace function public.yaseer_review_teacher_request(p_request_id uuid,p_approve boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare r public.teacher_requests%rowtype;
begin
  if not public.yaseer_is_admin() then raise exception 'غير مصرح'; end if;
  select * into r from public.teacher_requests where id=p_request_id for update;
  if not found or r.status <> 'pending' then raise exception 'الطلب غير موجود أو تمت مراجعته'; end if;
  if p_approve then
    update public.profiles set role='teacher',status='active',subject=r.subject where id=r.user_id;
    update public.teacher_requests set status='accepted',reviewed_at=now() where id=r.id;
  else
    update public.profiles set status='suspended' where id=r.user_id;
    update public.teacher_requests set status='rejected',reviewed_at=now() where id=r.id;
  end if;
  return jsonb_build_object('ok',true);
end; $$;
revoke all on function public.yaseer_review_teacher_request(uuid,boolean) from public;
grant execute on function public.yaseer_review_teacher_request(uuid,boolean) to authenticated;

-- Atomic code redemption. The row lock prevents two simultaneous claims exceeding max_uses.
create or replace function public.yaseer_redeem_code(p_code text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare c public.activation_codes%rowtype; v_uid uuid; v_content record;
begin
  v_uid := auth.uid();
  if v_uid is null or not public.yaseer_is_active_user() then raise exception 'الحساب غير مفعل أو يجب تسجيل الدخول'; end if;
  select * into c from public.activation_codes where upper(code)=upper(trim(p_code)) for update;
  if not found or not c.active then raise exception 'الكود غير صحيح أو غير فعال'; end if;
  if c.expires_at is not null and c.expires_at < now() then raise exception 'انتهت صلاحية الكود'; end if;
  if c.used_count >= c.max_uses then raise exception 'اكتمل عدد مرات استخدام هذا الكود'; end if;
  if exists(select 1 from public.activation_code_redemptions r where r.code_id=c.id and r.user_id=v_uid) then raise exception 'لقد استخدمت هذا الكود من قبل'; end if;
  insert into public.activation_code_redemptions(code_id,user_id) values(c.id,v_uid);
  if c.content_id is null then
    for v_content in select id from public.content where active=true and access='premium' loop
      insert into public.content_access(user_id,content_id) values(v_uid,v_content.id) on conflict do nothing;
    end loop;
  else
    insert into public.content_access(user_id,content_id) values(v_uid,c.content_id) on conflict do nothing;
  end if;
  update public.activation_codes set used_count=used_count+1 where id=c.id;
  return jsonb_build_object('ok',true);
end; $$;
revoke all on function public.yaseer_redeem_code(text) from public;
grant execute on function public.yaseer_redeem_code(text) to authenticated;

-- Private bucket. Uploads must be stored under the authenticated user's UUID folder.
insert into storage.buckets(id,name,public,file_size_limit)
values('yaseer-files','yaseer-files',false,262144000)
on conflict(id) do update set public=false,file_size_limit=262144000;
drop policy if exists "yaseer_files_authenticated_read" on storage.objects;
drop policy if exists "yaseer_files_teacher_upload_own_folder" on storage.objects;
drop policy if exists "yaseer_files_teacher_update_own_folder" on storage.objects;
drop policy if exists "yaseer_files_teacher_delete_own_folder" on storage.objects;
drop policy if exists yaseer_files_read_authorized on storage.objects;
create policy yaseer_files_read_authorized on storage.objects for select to authenticated using(
 bucket_id='yaseer-files' and (
   public.yaseer_is_admin() or
   (public.yaseer_is_active_user() and exists(select 1 from public.content c where c.storage_path=name and c.active=true and (
     c.access='free' or c.teacher_id=(select auth.uid()) or
     exists(select 1 from public.content_access a where a.user_id=(select auth.uid()) and a.content_id=c.id)
   )))
 )
);
drop policy if exists yaseer_files_insert_own_folder on storage.objects;
create policy yaseer_files_insert_own_folder on storage.objects for insert to authenticated with check(
 bucket_id='yaseer-files' and (public.yaseer_is_admin() or ((storage.foldername(name))[1]=(select auth.uid())::text and public.yaseer_is_active_teacher()))
);
drop policy if exists yaseer_files_update_own_folder on storage.objects;
create policy yaseer_files_update_own_folder on storage.objects for update to authenticated using(
 bucket_id='yaseer-files' and (public.yaseer_is_admin() or ((storage.foldername(name))[1]=(select auth.uid())::text and public.yaseer_is_active_teacher()))
) with check(bucket_id='yaseer-files' and (public.yaseer_is_admin() or (storage.foldername(name))[1]=(select auth.uid())::text));
drop policy if exists yaseer_files_delete_own_folder on storage.objects;
create policy yaseer_files_delete_own_folder on storage.objects for delete to authenticated using(
 bucket_id='yaseer-files' and (public.yaseer_is_admin() or ((storage.foldername(name))[1]=(select auth.uid())::text and public.yaseer_is_active_teacher()))
);

-- BOOTSTRAP: create your own account through the app's student registration form,
-- confirm its email if confirmation is enabled, then run this with that exact email:
-- update public.profiles set role='admin', status='active' where email='YOUR_EMAIL';
-- Never put a service_role/secret key or a database password in the browser.
