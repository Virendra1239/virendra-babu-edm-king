-- Optional Supabase cloud sharing setup for VirendraBabuEdmKing.
-- Does not modify legacy tables in database_schema.sql.

create table if not exists public.cloud_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default 'Cloud Admin',
  created_at timestamptz not null default now()
);

alter table public.cloud_admins enable row level security;
drop policy if exists "cloud admins can read their own allowlist row" on public.cloud_admins;
create policy "cloud admins can read their own allowlist row"
  on public.cloud_admins for select to authenticated
  using (user_id = (select auth.uid()));
drop policy if exists "restrict cloud admin reads to own row" on public.cloud_admins;
create policy "restrict cloud admin reads to own row"
  on public.cloud_admins as restrictive for select to public
  using (user_id = (select auth.uid()));
revoke all on public.cloud_admins from anon, authenticated;
grant select on public.cloud_admins to authenticated;

create table if not exists public.cloud_songs (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  title text not null,
  category text not null default 'EDM Trance',
  remixer_name text not null default 'Cloud Admin',
  audio_path text not null,
  audio_file_name text not null,
  thumb_path text,
  thumb_fit text not null default 'contain' check (thumb_fit in ('cover', 'contain')),
  size_bytes bigint not null default 0 check (size_bytes >= 0),
  bpm integer not null default 132 check (bpm between 60 and 220),
  downloads integer not null default 0 check (downloads >= 0),
  status text not null default 'published' check (status in ('published', 'draft')),
  created_at timestamptz not null default now()
);

-- Keep this setup repeatable when the table has already been created.
alter table public.cloud_songs add column if not exists owner_id uuid references auth.users(id) on delete cascade;
alter table public.cloud_songs add column if not exists title text;
alter table public.cloud_songs add column if not exists category text not null default 'EDM Trance';
alter table public.cloud_songs add column if not exists remixer_name text not null default 'Cloud Admin';
alter table public.cloud_songs add column if not exists audio_path text;
alter table public.cloud_songs add column if not exists audio_file_name text;
alter table public.cloud_songs add column if not exists thumb_path text;
alter table public.cloud_songs add column if not exists thumb_fit text not null default 'contain';
alter table public.cloud_songs add column if not exists size_bytes bigint not null default 0;
alter table public.cloud_songs add column if not exists bpm integer not null default 132;
alter table public.cloud_songs add column if not exists downloads integer not null default 0;
alter table public.cloud_songs add column if not exists status text not null default 'published';
alter table public.cloud_songs add column if not exists created_at timestamptz not null default now();

create index if not exists cloud_songs_published_created_idx
  on public.cloud_songs (created_at desc) where status = 'published';
create index if not exists cloud_songs_owner_idx on public.cloud_songs (owner_id);

alter table public.cloud_songs enable row level security;
drop policy if exists "anyone can read published cloud songs" on public.cloud_songs;
create policy "anyone can read published cloud songs"
  on public.cloud_songs for select to anon, authenticated
  using (status = 'published');
drop policy if exists "restrict cloud song reads to published rows" on public.cloud_songs;
create policy "restrict cloud song reads to published rows"
  on public.cloud_songs as restrictive for select to public
  using (status = 'published');

drop policy if exists "allowlisted owners can insert their cloud songs" on public.cloud_songs;
create policy "allowlisted owners can insert their cloud songs"
  on public.cloud_songs for insert to authenticated
  with check (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );
drop policy if exists "restrict cloud song inserts to allowlisted owner" on public.cloud_songs;
create policy "restrict cloud song inserts to allowlisted owner"
  on public.cloud_songs as restrictive for insert to public
  with check (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );

drop policy if exists "allowlisted owners can update their cloud songs" on public.cloud_songs;
create policy "allowlisted owners can update their cloud songs"
  on public.cloud_songs for update to authenticated
  using (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  )
  with check (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );
drop policy if exists "restrict cloud song updates to allowlisted owner" on public.cloud_songs;
create policy "restrict cloud song updates to allowlisted owner"
  on public.cloud_songs as restrictive for update to public
  using (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  )
  with check (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );

drop policy if exists "allowlisted owners can delete their cloud songs" on public.cloud_songs;
create policy "allowlisted owners can delete their cloud songs"
  on public.cloud_songs for delete to authenticated
  using (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );
drop policy if exists "restrict cloud song deletes to allowlisted owner" on public.cloud_songs;
create policy "restrict cloud song deletes to allowlisted owner"
  on public.cloud_songs as restrictive for delete to public
  using (
    owner_id = (select auth.uid())
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );

revoke all on public.cloud_songs from anon, authenticated;
grant select on public.cloud_songs to anon, authenticated;
grant insert, update, delete on public.cloud_songs to authenticated;

insert into storage.buckets (id, name, public)
values ('edm-audio', 'edm-audio', true)
on conflict (id) do update set public = excluded.public;

alter table storage.objects enable row level security;

drop policy if exists "public can read edm audio" on storage.objects;
create policy "public can read edm audio"
  on storage.objects for select to anon, authenticated
  using (bucket_id = 'edm-audio');

drop policy if exists "allowlisted admins upload under their uid" on storage.objects;
create policy "allowlisted admins upload under their uid"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'edm-audio'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );
drop policy if exists "restrict edm audio inserts to allowlisted uid path" on storage.objects;
create policy "restrict edm audio inserts to allowlisted uid path"
  on storage.objects as restrictive for insert to public
  with check (
    bucket_id <> 'edm-audio'
    or (
      (storage.foldername(name))[1] = (select auth.uid())::text
      and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
    )
  );

drop policy if exists "allowlisted admins update under their uid" on storage.objects;
create policy "allowlisted admins update under their uid"
  on storage.objects for update to authenticated
  using (
    bucket_id = 'edm-audio'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  )
  with check (
    bucket_id = 'edm-audio'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );
drop policy if exists "restrict edm audio updates to allowlisted uid path" on storage.objects;
create policy "restrict edm audio updates to allowlisted uid path"
  on storage.objects as restrictive for update to public
  using (
    bucket_id <> 'edm-audio'
    or (
      (storage.foldername(name))[1] = (select auth.uid())::text
      and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
    )
  )
  with check (
    bucket_id <> 'edm-audio'
    or (
      (storage.foldername(name))[1] = (select auth.uid())::text
      and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
    )
  );

drop policy if exists "allowlisted admins delete under their uid" on storage.objects;
create policy "allowlisted admins delete under their uid"
  on storage.objects for delete to authenticated
  using (
    bucket_id = 'edm-audio'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
  );
drop policy if exists "restrict edm audio deletes to allowlisted uid path" on storage.objects;
create policy "restrict edm audio deletes to allowlisted uid path"
  on storage.objects as restrictive for delete to public
  using (
    bucket_id <> 'edm-audio'
    or (
      (storage.foldername(name))[1] = (select auth.uid())::text
      and exists (select 1 from public.cloud_admins a where a.user_id = (select auth.uid()))
    )
  );

-- Add the cloud table once, if the standard Supabase Realtime publication exists.
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (
       select 1 from pg_publication_tables
       where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'cloud_songs'
     ) then
    alter publication supabase_realtime add table public.cloud_songs;
  end if;
end;
$$;