-- VoteOnline Awards database setup.
-- Run in Supabase SQL Editor. Replace YOUR_ADMIN_CODE before running.
create extension if not exists pgcrypto;

create table if not exists public.admins(user_id uuid primary key references auth.users(id) on delete cascade);
create table if not exists public.admin_config(id boolean primary key default true check(id),code_hash text not null);
insert into public.admin_config(id,code_hash) values(true,crypt('YOUR_ADMIN_CODE',gen_salt('bf')))
on conflict(id) do update set code_hash=excluded.code_hash;

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.admins where user_id=auth.uid()); $$;

create table if not exists public.polls(
 id uuid primary key default gen_random_uuid(), title text not null, description text default '',
 is_open boolean not null default true, created_at timestamptz not null default now()
);
create table if not exists public.options(
 id uuid primary key default gen_random_uuid(), poll_id uuid not null references public.polls(id) on delete cascade,
 name text not null, image_url text not null
);
create table if not exists public.votes(
 id uuid primary key default gen_random_uuid(), poll_id uuid not null references public.polls(id) on delete cascade,
 option_id uuid not null references public.options(id) on delete cascade,
 user_id uuid not null references auth.users(id) on delete cascade,
 created_at timestamptz not null default now(), unique(poll_id,user_id)
);
create table if not exists public.suggestions(
 id uuid primary key default gen_random_uuid(), poll_id uuid not null references public.polls(id) on delete cascade,
 name text not null, image_url text not null, user_id uuid not null references auth.users(id) on delete cascade,
 status text not null default 'pending' check(status in ('pending','approved','rejected')),
 created_at timestamptz not null default now()
);

alter table public.admins enable row level security;
alter table public.admin_config enable row level security;
alter table public.polls enable row level security;
alter table public.options enable row level security;
alter table public.votes enable row level security;
alter table public.suggestions enable row level security;

create policy "admins read own row" on public.admins for select using(user_id=auth.uid());
create policy "public read open polls" on public.polls for select using(is_open or public.is_admin());
create policy "admins manage polls" on public.polls for all using(public.is_admin()) with check(public.is_admin());
create policy "public read options" on public.options for select using(exists(select 1 from public.polls p where p.id=poll_id and (p.is_open or public.is_admin())));
create policy "admins manage options" on public.options for all using(public.is_admin()) with check(public.is_admin());
create policy "signed-in users cast one immutable vote" on public.votes for insert to authenticated
 with check(user_id=auth.uid() and exists(select 1 from public.polls p where p.id=poll_id and p.is_open)
 and exists(select 1 from public.options o where o.id=option_id and o.poll_id=poll_id));
create policy "admins read votes" on public.votes for select using(public.is_admin());
-- No UPDATE or DELETE policy exists for votes: submitted votes cannot be changed or removed by clients.
create policy "signed-in users submit suggestions" on public.suggestions for insert to authenticated with check(user_id=auth.uid() and status='pending' and exists(select 1 from public.polls p where p.id=poll_id and p.is_open));
create policy "users see own suggestions" on public.suggestions for select to authenticated using(user_id=auth.uid() or public.is_admin());
create policy "admins manage suggestions" on public.suggestions for all using(public.is_admin()) with check(public.is_admin());

create or replace function public.admin_results(p_code text)
returns table(poll_title text,option_name text,votes bigint)
language plpgsql security definer set search_path=public
as $$
begin
 if not exists(select 1 from public.admin_config where code_hash=crypt(p_code,code_hash)) then raise exception 'Invalid admin code'; end if;
 return query select p.title,o.name,count(v.id)::bigint from public.polls p join public.options o on o.poll_id=p.id
 left join public.votes v on v.option_id=o.id and v.poll_id=p.id group by p.id,p.title,o.id,o.name order by p.created_at desc,o.name;
end; $$;
revoke all on function public.admin_results(text) from public;
grant execute on function public.admin_results(text) to anon,authenticated;

create or replace function public.review_suggestion(p_suggestion_id uuid,p_approved boolean)
returns void language plpgsql security definer set search_path=public
as $$
declare s public.suggestions%rowtype;
begin
 if not public.is_admin() then raise exception 'Admin only'; end if;
 select * into s from public.suggestions where id=p_suggestion_id and status='pending' for update;
 if not found then raise exception 'Suggestion not found or already reviewed'; end if;
 if p_approved then
   insert into public.options(poll_id,name,image_url) values(s.poll_id,s.name,s.image_url);
   update public.suggestions set status='approved' where id=p_suggestion_id;
 else
   update public.suggestions set status='rejected' where id=p_suggestion_id;
 end if;
end; $$;
revoke all on function public.review_suggestion(uuid,boolean) from public;
grant execute on function public.review_suggestion(uuid,boolean) to authenticated;

insert into storage.buckets(id,name,public) values('nominee-photos','nominee-photos',true)
on conflict(id) do update set public=true;
create policy "public view nominee photos" on storage.objects for select using(bucket_id='nominee-photos');
create policy "users upload suggestion photos and admins upload nominees" on storage.objects for insert to authenticated
 with check(bucket_id='nominee-photos' and (
   public.is_admin() or
   (auth.uid() is not null and (storage.foldername(name))[1]='suggestions'
    and (storage.foldername(name))[2]=auth.uid()::text)
 ));
create policy "admins update nominee photos" on storage.objects for update to authenticated using(bucket_id='nominee-photos' and public.is_admin());
create policy "admins delete nominee photos" on storage.objects for delete to authenticated using(bucket_id='nominee-photos' and public.is_admin());

-- After you sign in to the site once, find your account UUID in Authentication > Users:
-- insert into public.admins(user_id) values('YOUR_AUTH_USER_UUID');
