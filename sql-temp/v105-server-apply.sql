-- SHENA v105 server apply (owner approved 2026-12-20: "Apply කරලා")
-- Project: MAIN Supabase ref qnwygtoyfkrukoqnnptt. Live server v94.
-- PART 1 fixes owner screenshot 2026-12-20 04:28:
--   "Could not post status: permission denied for function v94_actor_suspended"
-- Root cause: v94 storage restrictive policies call
-- public.v94_actor_suspended() / public._i45_session_revoked(), but
-- EXECUTE was revoked from authenticated, so every authenticated
-- storage insert/update/delete (status media upload) fails with
-- permission denied. RLS policy expressions run as the querying role,
-- so policy-called helpers MUST be executable by authenticated.
-- These are security-definer helpers returning only the caller's own
-- suspended/revoked state. This grants EXECUTE on every public.*
-- function referenced by an existing RLS policy (same class of bug),
-- nothing else. No data touched, idempotent, free-only.
begin;
do $$
declare r record; fn text;
begin
  for r in
    select coalesce(qual,'') || ' ' || coalesce(with_check,'') as expr
    from pg_policies where schemaname in ('public','storage')
  loop
    for fn in
      select distinct (regexp_matches(r.expr, 'public\.([a-zA-Z0-9_]+)\s*\(', 'g'))[1]
    loop
      if exists (select 1 from pg_proc p join pg_namespace n
                 on n.oid = p.pronamespace
                 where n.nspname = 'public' and p.proname = fn) then
        execute format(
          'grant execute on function public.%I(%s) to authenticated',
          fn,
          (select pg_get_function_identity_arguments(p.oid)
           from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname = fn limit 1));
      end if;
    end loop;
  end loop;
end $$;
commit;
-- Verify PART 1 (expect true):
-- select has_function_privilege('authenticated',
--   'public.v94_actor_suspended()', 'execute');

-- ============================================================
-- PART 2: v103 social tables (build/v103-social.sql, standalone-safe
-- on live v94; writes NO migration marker, max(version) stays 94).
-- ============================================================
-- =====================================================================
-- SHENA v103 (client) — social features server sync
-- PREPARED ONLY, NOT APPLIED. Owner approval required before running.
-- Main Supabase project ref: qnwygtoyfkrukoqnnptt. Live server: v94.
--
-- DEPENDENCY: STANDALONE-SAFE on live v94. The only pre-existing
-- object used is public.profiles(id) (present since long before
-- v51). This file does NOT require the prepared v95-v102 chain and
-- does NOT touch any existing table, policy, bucket or Edge function.
-- It may be applied before or after that chain; re-running it is
-- idempotent either way.
--
-- MARKER: prior Lane-F files (v92-v102) write public.shena_migrations
-- as their last step. This file deliberately does NOT insert a
-- version-103 marker: that marker belongs to the prepared chain
-- (its v103 asserts marker 102 first), and writing 103 while the
-- live server is still v94 would falsely claim the chain is applied.
-- app_release is likewise NOT bumped here (v51/v73 convention: the
-- release row is published separately, only after the APK exists).
--
-- WARNING — filename collision: this file replaces the previous
-- build/v103-social.sql, which was the Lane-F chain file (asserted marker
-- 102, capability/payment-ledger fixes). If the v95+ chain is ever
-- applied, that Lane-F v103 content must first be restored under a
-- different name (e.g. v103-lanef.sql) or its fixes are lost. This
-- social file neither needs nor provides them.
--
-- Conventions matched from v51.sql / v73-workerB.sql / v74-workerB.sql
-- / build/v94.sql: public schema, uuid PKs default gen_random_uuid(),
-- FKs to public.profiles(id) on delete cascade, RLS enabled on every
-- table, drop policy if exists before create policy, auth.uid()
-- pinning, revoke from public/anon, grants to authenticated only
-- ("public read" below = any signed-in user; anon gets nothing),
-- char_length checks, per-user cap triggers (v51 bot-token style).
--
-- FREE-ONLY guards: caption/body length checks, declared short size
-- <= 25 MB, per-user total + per-day row caps (trigger, advisory-
-- locked per user), 50-participant voice-room ceiling. No paid
-- service, no service_role key, no secrets in this file.
--
-- Storage: NO new bucket. Short/creator media reuses the existing
-- `media` bucket under shorts/<auth.uid()>/<uuid>.<ext> (the
-- own-uid-folder convention already used for media uploads); the
-- existing media policies and the v94 restrictive storage guard
-- keep governing writes. Bucket file-size limits are a dashboard
-- setting and are NOT changed here (lowering `media` blindly could
-- break existing larger uploads); see v103-server-instructions.md.
--
-- Honest limits: size_bytes is client-declared, not proof of the
-- stored object's size; visibility 'followers' currently behaves as
-- owner-only (no follow graph in scope — not faked); views_count is
-- not incremented server-side in v103; reports are reviewed manually
-- by the owner (no auto-moderation).
-- =====================================================================
begin;

-- Preflight: fail loudly (and roll back) if the one dependency is
-- missing, instead of half-applying.
do $$ begin
  if to_regclass('public.profiles') is null then
    raise exception 'v103 social: public.profiles missing — wrong project?';
  end if;
end $$;

-- ---------------------------------------------------------------------
-- Shared helpers
-- ---------------------------------------------------------------------
-- Per-user row cap. Args: table, owner column, max total, max/day.
-- Advisory xact lock per (table,user) makes the cap exact under
-- concurrent inserts. SECURITY DEFINER so the count is not filtered
-- by the caller's RLS view.
create or replace function public.v103_row_cap()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  v_owner uuid := (to_jsonb(new) ->> TG_ARGV[1])::uuid;
  v_total integer; v_day integer;
begin
  perform pg_advisory_xact_lock(hashtext(TG_ARGV[0] || ':' || v_owner::text));
  execute format(
    'select count(*), count(*) filter (where created_at > now() - interval ''1 day'')
       from public.%I where %I = $1', TG_ARGV[0], TG_ARGV[1])
    into v_total, v_day using v_owner;
  if v_total >= TG_ARGV[2]::integer then
    raise exception 'v103 cap: % limit % per user reached', TG_ARGV[0], TG_ARGV[2];
  end if;
  if v_day >= TG_ARGV[3]::integer then
    raise exception 'v103 cap: % daily limit % per user reached', TG_ARGV[0], TG_ARGV[3];
  end if;
  return new;
end $$;
revoke execute on function public.v103_row_cap() from public, anon, authenticated;

create or replace function public.v103_touch_updated_at()
returns trigger language plpgsql set search_path = public as $$
begin new.updated_at := now(); return new; end $$;
revoke execute on function public.v103_touch_updated_at() from public, anon, authenticated;

-- Protected columns: a signed-in client can never set its own
-- counts / verified flag / pin. Silent revert (not raise) so a
-- client that sends the whole row back does not fail its edit.
-- Passes through for count-maintenance triggers (depth > 1) and
-- for dashboard/service access (auth.uid() is null).
create or replace function public.v103_guard_protected()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if pg_trigger_depth() > 1 or auth.uid() is null then return new; end if;
  if TG_TABLE_NAME = 'v103_shorts' then
    new.likes_count := old.likes_count;
    new.comments_count := old.comments_count;
    new.views_count := old.views_count;
    new.created_at := old.created_at;
    new.updated_at := now();
  elsif TG_TABLE_NAME = 'v103_creator_profiles' then
    new.is_verified := old.is_verified;
    new.followers_count := old.followers_count;
    new.created_at := old.created_at;
  elsif TG_TABLE_NAME = 'v103_creator_posts' then
    new.likes_count := old.likes_count;
    new.created_at := old.created_at;
  elsif TG_TABLE_NAME = 'v103_forum_topics' then
    new.replies_count := old.replies_count;
    new.pinned := old.pinned;
    new.created_at := old.created_at;
    new.updated_at := now();
  end if;
  return new;
end $$;
revoke execute on function public.v103_guard_protected() from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 1. Shorts (short videos) + likes + comments
-- ---------------------------------------------------------------------
create table if not exists public.v103_shorts (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  video_url text not null check (video_url like 'https://%' and char_length(video_url) <= 2048),
  storage_path text check (storage_path is null or char_length(storage_path) <= 512),
  caption text not null default '' check (char_length(caption) <= 300),
  likes_count integer not null default 0 check (likes_count >= 0),
  comments_count integer not null default 0 check (comments_count >= 0),
  views_count integer not null default 0 check (views_count >= 0),
  duration_seconds integer check (duration_seconds is null or duration_seconds between 1 and 180),
  size_bytes bigint check (size_bytes is null or size_bytes between 0 and 26214400), -- 25 MB
  visibility text not null default 'public'
    check (visibility in ('public', 'followers', 'private')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists v103_shorts_feed_idx
  on public.v103_shorts (created_at desc) where visibility = 'public';
create index if not exists v103_shorts_owner_idx
  on public.v103_shorts (owner_id, created_at desc);
alter table public.v103_shorts enable row level security;
revoke all on public.v103_shorts from public, anon;
grant select, insert, update, delete on public.v103_shorts to authenticated;
drop policy if exists v103_shorts_select on public.v103_shorts;
create policy v103_shorts_select on public.v103_shorts
  for select to authenticated
  using (visibility = 'public' or owner_id = auth.uid());
drop policy if exists v103_shorts_insert on public.v103_shorts;
create policy v103_shorts_insert on public.v103_shorts
  for insert to authenticated
  with check (owner_id = auth.uid() and likes_count = 0
              and comments_count = 0 and views_count = 0);
drop policy if exists v103_shorts_update on public.v103_shorts;
create policy v103_shorts_update on public.v103_shorts
  for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());
drop policy if exists v103_shorts_delete on public.v103_shorts;
create policy v103_shorts_delete on public.v103_shorts
  for delete to authenticated
  using (owner_id = auth.uid());
drop trigger if exists v103_shorts_cap on public.v103_shorts;
create trigger v103_shorts_cap before insert on public.v103_shorts
  for each row execute function public.v103_row_cap('v103_shorts', 'owner_id', '50', '5');
drop trigger if exists v103_shorts_guard on public.v103_shorts;
create trigger v103_shorts_guard before update on public.v103_shorts
  for each row execute function public.v103_guard_protected();

create table if not exists public.v103_short_likes (
  short_id uuid not null references public.v103_shorts(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (short_id, user_id)
);
create index if not exists v103_short_likes_user_idx
  on public.v103_short_likes (user_id, created_at desc);
alter table public.v103_short_likes enable row level security;
revoke all on public.v103_short_likes from public, anon;
grant select, insert, delete on public.v103_short_likes to authenticated;
drop policy if exists v103_short_likes_select on public.v103_short_likes;
create policy v103_short_likes_select on public.v103_short_likes
  for select to authenticated
  using (exists (select 1 from public.v103_shorts s
                 where s.id = short_id
                   and (s.visibility = 'public' or s.owner_id = auth.uid()))
         or user_id = auth.uid());
drop policy if exists v103_short_likes_insert on public.v103_short_likes;
create policy v103_short_likes_insert on public.v103_short_likes
  for insert to authenticated
  with check (user_id = auth.uid()
              and exists (select 1 from public.v103_shorts s
                          where s.id = short_id
                            and (s.visibility = 'public' or s.owner_id = auth.uid())));
drop policy if exists v103_short_likes_delete on public.v103_short_likes;
create policy v103_short_likes_delete on public.v103_short_likes
  for delete to authenticated
  using (user_id = auth.uid());

create or replace function public.v103_short_like_count()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if TG_OP = 'INSERT' then
    update public.v103_shorts set likes_count = likes_count + 1 where id = new.short_id;
    return new;
  else
    update public.v103_shorts
       set likes_count = greatest(0, likes_count - 1) where id = old.short_id;
    return old;
  end if;
end $$;
revoke execute on function public.v103_short_like_count() from public, anon, authenticated;
drop trigger if exists v103_short_likes_count on public.v103_short_likes;
create trigger v103_short_likes_count after insert or delete on public.v103_short_likes
  for each row execute function public.v103_short_like_count();

create table if not exists public.v103_short_comments (
  id uuid primary key default gen_random_uuid(),
  short_id uuid not null references public.v103_shorts(id) on delete cascade,
  author_id uuid not null references public.profiles(id) on delete cascade,
  body text not null check (char_length(btrim(body)) between 1 and 500),
  created_at timestamptz not null default now()
);
create index if not exists v103_short_comments_short_idx
  on public.v103_short_comments (short_id, created_at);
create index if not exists v103_short_comments_author_idx
  on public.v103_short_comments (author_id, created_at desc);
alter table public.v103_short_comments enable row level security;
revoke all on public.v103_short_comments from public, anon;
grant select, insert, update, delete on public.v103_short_comments to authenticated;
drop policy if exists v103_short_comments_select on public.v103_short_comments;
create policy v103_short_comments_select on public.v103_short_comments
  for select to authenticated
  using (exists (select 1 from public.v103_shorts s
                 where s.id = short_id
                   and (s.visibility = 'public' or s.owner_id = auth.uid()))
         or author_id = auth.uid());
drop policy if exists v103_short_comments_insert on public.v103_short_comments;
create policy v103_short_comments_insert on public.v103_short_comments
  for insert to authenticated
  with check (author_id = auth.uid()
              and exists (select 1 from public.v103_shorts s
                          where s.id = short_id
                            and (s.visibility = 'public' or s.owner_id = auth.uid())));
drop policy if exists v103_short_comments_update on public.v103_short_comments;
create policy v103_short_comments_update on public.v103_short_comments
  for update to authenticated
  using (author_id = auth.uid()) with check (author_id = auth.uid());
drop policy if exists v103_short_comments_delete on public.v103_short_comments;
create policy v103_short_comments_delete on public.v103_short_comments
  for delete to authenticated
  using (author_id = auth.uid()
         or exists (select 1 from public.v103_shorts s
                    where s.id = short_id and s.owner_id = auth.uid()));
drop trigger if exists v103_short_comments_cap on public.v103_short_comments;
create trigger v103_short_comments_cap before insert on public.v103_short_comments
  for each row execute function public.v103_row_cap('v103_short_comments', 'author_id', '1000', '100');

create or replace function public.v103_short_comment_count()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if TG_OP = 'INSERT' then
    update public.v103_shorts set comments_count = comments_count + 1 where id = new.short_id;
    return new;
  else
    update public.v103_shorts
       set comments_count = greatest(0, comments_count - 1) where id = old.short_id;
    return old;
  end if;
end $$;
revoke execute on function public.v103_short_comment_count() from public, anon, authenticated;
drop trigger if exists v103_short_comments_count on public.v103_short_comments;
create trigger v103_short_comments_count after insert or delete on public.v103_short_comments
  for each row execute function public.v103_short_comment_count();

-- ---------------------------------------------------------------------
-- 2. Creator profiles + posts
--    (separate from public.profiles: opt-in creator identity only;
--     is_verified / followers_count are owner/dashboard-set, never
--     self-set — see v103_guard_protected)
-- ---------------------------------------------------------------------
create table if not exists public.v103_creator_profiles (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  handle text not null unique check (handle ~ '^[a-z0-9_]{3,30}$'),
  display_name text not null default '' check (char_length(display_name) <= 60),
  bio text not null default '' check (char_length(bio) <= 300),
  avatar_url text check (avatar_url is null
                         or (avatar_url like 'https://%' and char_length(avatar_url) <= 2048)),
  category text not null default '' check (char_length(category) <= 40),
  followers_count integer not null default 0 check (followers_count >= 0),
  is_verified boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.v103_creator_profiles enable row level security;
revoke all on public.v103_creator_profiles from public, anon;
grant select, insert, update, delete on public.v103_creator_profiles to authenticated;
drop policy if exists v103_creator_profiles_select on public.v103_creator_profiles;
create policy v103_creator_profiles_select on public.v103_creator_profiles
  for select to authenticated using (true);
drop policy if exists v103_creator_profiles_insert on public.v103_creator_profiles;
create policy v103_creator_profiles_insert on public.v103_creator_profiles
  for insert to authenticated
  with check (user_id = auth.uid() and is_verified = false and followers_count = 0);
drop policy if exists v103_creator_profiles_update on public.v103_creator_profiles;
create policy v103_creator_profiles_update on public.v103_creator_profiles
  for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
drop policy if exists v103_creator_profiles_delete on public.v103_creator_profiles;
create policy v103_creator_profiles_delete on public.v103_creator_profiles
  for delete to authenticated
  using (user_id = auth.uid());
drop trigger if exists v103_creator_profiles_guard on public.v103_creator_profiles;
create trigger v103_creator_profiles_guard before update on public.v103_creator_profiles
  for each row execute function public.v103_guard_protected();
drop trigger if exists v103_creator_profiles_touch on public.v103_creator_profiles;
create trigger v103_creator_profiles_touch before update on public.v103_creator_profiles
  for each row execute function public.v103_touch_updated_at();

create table if not exists public.v103_creator_posts (
  id uuid primary key default gen_random_uuid(),
  creator_id uuid not null references public.profiles(id) on delete cascade,
  title text not null default '' check (char_length(title) <= 120),
  body text not null default '' check (char_length(body) <= 5000),
  media_url text check (media_url is null
                        or (media_url like 'https://%' and char_length(media_url) <= 2048)),
  media_type text not null default 'text' check (media_type in ('text', 'image', 'video')),
  likes_count integer not null default 0 check (likes_count >= 0),
  visibility text not null default 'public'
    check (visibility in ('public', 'followers', 'private')),
  created_at timestamptz not null default now(),
  check (char_length(btrim(title)) > 0 or char_length(btrim(body)) > 0 or media_url is not null)
);
create index if not exists v103_creator_posts_feed_idx
  on public.v103_creator_posts (created_at desc) where visibility = 'public';
create index if not exists v103_creator_posts_creator_idx
  on public.v103_creator_posts (creator_id, created_at desc);
alter table public.v103_creator_posts enable row level security;
revoke all on public.v103_creator_posts from public, anon;
grant select, insert, update, delete on public.v103_creator_posts to authenticated;
drop policy if exists v103_creator_posts_select on public.v103_creator_posts;
create policy v103_creator_posts_select on public.v103_creator_posts
  for select to authenticated
  using (visibility = 'public' or creator_id = auth.uid());
drop policy if exists v103_creator_posts_insert on public.v103_creator_posts;
create policy v103_creator_posts_insert on public.v103_creator_posts
  for insert to authenticated
  with check (creator_id = auth.uid() and likes_count = 0);
drop policy if exists v103_creator_posts_update on public.v103_creator_posts;
create policy v103_creator_posts_update on public.v103_creator_posts
  for update to authenticated
  using (creator_id = auth.uid()) with check (creator_id = auth.uid());
drop policy if exists v103_creator_posts_delete on public.v103_creator_posts;
create policy v103_creator_posts_delete on public.v103_creator_posts
  for delete to authenticated
  using (creator_id = auth.uid());
drop trigger if exists v103_creator_posts_cap on public.v103_creator_posts;
create trigger v103_creator_posts_cap before insert on public.v103_creator_posts
  for each row execute function public.v103_row_cap('v103_creator_posts', 'creator_id', '200', '20');
drop trigger if exists v103_creator_posts_guard on public.v103_creator_posts;
create trigger v103_creator_posts_guard before update on public.v103_creator_posts
  for each row execute function public.v103_guard_protected();

-- ---------------------------------------------------------------------
-- 3. Forum topics + replies
-- ---------------------------------------------------------------------
create table if not exists public.v103_forum_topics (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references public.profiles(id) on delete cascade,
  title text not null check (char_length(btrim(title)) between 3 and 160),
  body text not null default '' check (char_length(body) <= 5000),
  category text not null default 'general' check (char_length(category) between 1 and 40),
  replies_count integer not null default 0 check (replies_count >= 0),
  pinned boolean not null default false,
  last_reply_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists v103_forum_topics_feed_idx
  on public.v103_forum_topics (pinned desc, coalesce(last_reply_at, created_at) desc);
create index if not exists v103_forum_topics_category_idx
  on public.v103_forum_topics (category, created_at desc);
create index if not exists v103_forum_topics_author_idx
  on public.v103_forum_topics (author_id, created_at desc);
alter table public.v103_forum_topics enable row level security;
revoke all on public.v103_forum_topics from public, anon;
grant select, insert, update, delete on public.v103_forum_topics to authenticated;
drop policy if exists v103_forum_topics_select on public.v103_forum_topics;
create policy v103_forum_topics_select on public.v103_forum_topics
  for select to authenticated using (true);
drop policy if exists v103_forum_topics_insert on public.v103_forum_topics;
create policy v103_forum_topics_insert on public.v103_forum_topics
  for insert to authenticated
  with check (author_id = auth.uid() and replies_count = 0 and pinned = false);
drop policy if exists v103_forum_topics_update on public.v103_forum_topics;
create policy v103_forum_topics_update on public.v103_forum_topics
  for update to authenticated
  using (author_id = auth.uid()) with check (author_id = auth.uid());
drop policy if exists v103_forum_topics_delete on public.v103_forum_topics;
create policy v103_forum_topics_delete on public.v103_forum_topics
  for delete to authenticated
  using (author_id = auth.uid());
drop trigger if exists v103_forum_topics_cap on public.v103_forum_topics;
create trigger v103_forum_topics_cap before insert on public.v103_forum_topics
  for each row execute function public.v103_row_cap('v103_forum_topics', 'author_id', '200', '10');
drop trigger if exists v103_forum_topics_guard on public.v103_forum_topics;
create trigger v103_forum_topics_guard before update on public.v103_forum_topics
  for each row execute function public.v103_guard_protected();

create table if not exists public.v103_forum_replies (
  id uuid primary key default gen_random_uuid(),
  topic_id uuid not null references public.v103_forum_topics(id) on delete cascade,
  author_id uuid not null references public.profiles(id) on delete cascade,
  body text not null check (char_length(btrim(body)) between 1 and 2000),
  created_at timestamptz not null default now()
);
create index if not exists v103_forum_replies_topic_idx
  on public.v103_forum_replies (topic_id, created_at);
create index if not exists v103_forum_replies_author_idx
  on public.v103_forum_replies (author_id, created_at desc);
alter table public.v103_forum_replies enable row level security;
revoke all on public.v103_forum_replies from public, anon;
grant select, insert, update, delete on public.v103_forum_replies to authenticated;
drop policy if exists v103_forum_replies_select on public.v103_forum_replies;
create policy v103_forum_replies_select on public.v103_forum_replies
  for select to authenticated using (true);
drop policy if exists v103_forum_replies_insert on public.v103_forum_replies;
create policy v103_forum_replies_insert on public.v103_forum_replies
  for insert to authenticated
  with check (author_id = auth.uid());
drop policy if exists v103_forum_replies_update on public.v103_forum_replies;
create policy v103_forum_replies_update on public.v103_forum_replies
  for update to authenticated
  using (author_id = auth.uid()) with check (author_id = auth.uid());
drop policy if exists v103_forum_replies_delete on public.v103_forum_replies;
create policy v103_forum_replies_delete on public.v103_forum_replies
  for delete to authenticated
  using (author_id = auth.uid()
         or exists (select 1 from public.v103_forum_topics t
                    where t.id = topic_id and t.author_id = auth.uid()));
drop trigger if exists v103_forum_replies_cap on public.v103_forum_replies;
create trigger v103_forum_replies_cap before insert on public.v103_forum_replies
  for each row execute function public.v103_row_cap('v103_forum_replies', 'author_id', '2000', '100');

create or replace function public.v103_forum_reply_count()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if TG_OP = 'INSERT' then
    update public.v103_forum_topics
       set replies_count = replies_count + 1, last_reply_at = now()
     where id = new.topic_id;
    return new;
  else
    update public.v103_forum_topics
       set replies_count = greatest(0, replies_count - 1)
     where id = old.topic_id;
    return old;
  end if;
end $$;
revoke execute on function public.v103_forum_reply_count() from public, anon, authenticated;
drop trigger if exists v103_forum_replies_count on public.v103_forum_replies;
create trigger v103_forum_replies_count after insert or delete on public.v103_forum_replies
  for each row execute function public.v103_forum_reply_count();

-- ---------------------------------------------------------------------
-- 4. Reports for social targets.
--    Existing public.reports is profile-shaped (reporter_id,
--    reported_profile_id, reason; category check limited to
--    spam/harassment/fake/other) with no target_type/target_id, so
--    it is left untouched and social reports get their own table.
--    Reporter reads own reports only; no client update/delete —
--    resolution is owner/dashboard work.
-- ---------------------------------------------------------------------
create table if not exists public.v103_reports (
  id uuid primary key default gen_random_uuid(),
  reporter_id uuid not null references public.profiles(id) on delete cascade,
  target_type text not null check (target_type in
    ('short', 'short_comment', 'creator_post', 'forum_topic', 'forum_reply',
     'voice_room', 'profile')),
  target_id uuid not null,
  category text not null default 'other' check (category in
    ('spam', 'harassment', 'fake', 'copyright', 'other')),
  reason text not null default '' check (char_length(reason) <= 1000),
  status text not null default 'open' check (status in ('open', 'resolved', 'dismissed')),
  created_at timestamptz not null default now(),
  resolved_at timestamptz
);
create index if not exists v103_reports_queue_idx
  on public.v103_reports (created_at desc) where status = 'open';
create index if not exists v103_reports_reporter_idx
  on public.v103_reports (reporter_id, created_at desc);
-- One OPEN report per reporter per target (re-report after
-- resolution allowed) — same pattern as v51 reports guard.
create unique index if not exists v103_reports_one_open_idx
  on public.v103_reports (reporter_id, target_type, target_id)
  where status = 'open';
alter table public.v103_reports enable row level security;
revoke all on public.v103_reports from public, anon;
grant select, insert on public.v103_reports to authenticated;
drop policy if exists v103_reports_select on public.v103_reports;
create policy v103_reports_select on public.v103_reports
  for select to authenticated
  using (reporter_id = auth.uid());
drop policy if exists v103_reports_insert on public.v103_reports;
create policy v103_reports_insert on public.v103_reports
  for insert to authenticated
  with check (reporter_id = auth.uid() and status = 'open' and resolved_at is null);
drop trigger if exists v103_reports_cap on public.v103_reports;
create trigger v103_reports_cap before insert on public.v103_reports
  for each row execute function public.v103_row_cap('v103_reports', 'reporter_id', '500', '20');

-- ---------------------------------------------------------------------
-- 5. Voice rooms — METADATA ONLY. No audio is stored server-side;
--    live audio stays on the existing call/WebRTC path. One live
--    room per host; 50-participant ceiling matches the meeting cap.
-- ---------------------------------------------------------------------
create table if not exists public.v103_voice_rooms (
  id uuid primary key default gen_random_uuid(),
  host_id uuid not null references public.profiles(id) on delete cascade,
  title text not null check (char_length(btrim(title)) between 1 and 80),
  topic text not null default '' check (char_length(topic) <= 120),
  is_live boolean not null default true,
  participant_count integer not null default 1 check (participant_count between 0 and 50),
  max_participants integer not null default 50 check (max_participants between 2 and 50),
  started_at timestamptz not null default now(),
  ended_at timestamptz,
  created_at timestamptz not null default now(),
  check (participant_count <= max_participants),
  check (is_live or ended_at is not null)
);
create index if not exists v103_voice_rooms_live_idx
  on public.v103_voice_rooms (started_at desc) where is_live;
create index if not exists v103_voice_rooms_host_idx
  on public.v103_voice_rooms (host_id, created_at desc);
create unique index if not exists v103_voice_rooms_one_live_idx
  on public.v103_voice_rooms (host_id) where is_live;
alter table public.v103_voice_rooms enable row level security;
revoke all on public.v103_voice_rooms from public, anon;
grant select, insert, update, delete on public.v103_voice_rooms to authenticated;
drop policy if exists v103_voice_rooms_select on public.v103_voice_rooms;
create policy v103_voice_rooms_select on public.v103_voice_rooms
  for select to authenticated using (true);
drop policy if exists v103_voice_rooms_insert on public.v103_voice_rooms;
create policy v103_voice_rooms_insert on public.v103_voice_rooms
  for insert to authenticated
  with check (host_id = auth.uid());
drop policy if exists v103_voice_rooms_update on public.v103_voice_rooms;
create policy v103_voice_rooms_update on public.v103_voice_rooms
  for update to authenticated
  using (host_id = auth.uid()) with check (host_id = auth.uid());
drop policy if exists v103_voice_rooms_delete on public.v103_voice_rooms;
create policy v103_voice_rooms_delete on public.v103_voice_rooms
  for delete to authenticated
  using (host_id = auth.uid());
drop trigger if exists v103_voice_rooms_cap on public.v103_voice_rooms;
create trigger v103_voice_rooms_cap before insert on public.v103_voice_rooms
  for each row execute function public.v103_row_cap('v103_voice_rooms', 'host_id', '100', '10');

-- ---------------------------------------------------------------------
-- 6. Collectibles (showcase items; no payments, no trading)
-- ---------------------------------------------------------------------
create table if not exists public.v103_collectibles (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  kind text not null default 'item' check (char_length(kind) between 1 and 40),
  name text not null check (char_length(btrim(name)) between 1 and 80),
  image_url text check (image_url is null
                        or (image_url like 'https://%' and char_length(image_url) <= 2048)),
  rarity text not null default 'common'
    check (rarity in ('common', 'rare', 'epic', 'legendary')),
  metadata jsonb not null default '{}'::jsonb
    check (jsonb_typeof(metadata) = 'object' and pg_column_size(metadata) <= 2048),
  created_at timestamptz not null default now()
);
create index if not exists v103_collectibles_owner_idx
  on public.v103_collectibles (owner_id, created_at desc);
alter table public.v103_collectibles enable row level security;
revoke all on public.v103_collectibles from public, anon;
grant select, insert, update, delete on public.v103_collectibles to authenticated;
drop policy if exists v103_collectibles_select on public.v103_collectibles;
create policy v103_collectibles_select on public.v103_collectibles
  for select to authenticated using (true);
drop policy if exists v103_collectibles_insert on public.v103_collectibles;
create policy v103_collectibles_insert on public.v103_collectibles
  for insert to authenticated
  with check (owner_id = auth.uid());
drop policy if exists v103_collectibles_update on public.v103_collectibles;
create policy v103_collectibles_update on public.v103_collectibles
  for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());
drop policy if exists v103_collectibles_delete on public.v103_collectibles;
create policy v103_collectibles_delete on public.v103_collectibles
  for delete to authenticated
  using (owner_id = auth.uid());
drop trigger if exists v103_collectibles_cap on public.v103_collectibles;
create trigger v103_collectibles_cap before insert on public.v103_collectibles
  for each row execute function public.v103_row_cap('v103_collectibles', 'owner_id', '200', '50');

commit;

-- =====================================================================
-- Verify (read-only; run AFTER applying — see
-- v103-server-instructions.md for expected results):
--   select count(*) from information_schema.tables
--    where table_schema='public' and table_name like 'v103\_%';  -- 10
--   select count(*) from pg_policies
--    where schemaname='public' and tablename like 'v103\_%';     -- 37
--   select relname, relrowsecurity from pg_class
--    where relname like 'v103\_%' and relkind='r'
--    order by relname;                       -- 10 rows, all true
--   select max(version) from public.shena_migrations;  -- still 94
--     (this file writes no marker, on purpose)
-- NOTE: the SQL editor runs as postgres and bypasses RLS — do not
-- judge policies from editor selects; test from the app with two
-- accounts (instructions §5).
-- =====================================================================
