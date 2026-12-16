-- القطة: إعداد قاعدة البيانات في Supabase
-- انسخ هذا الملف كامل والصقه في SQL Editor ثم اضغط Run. تقدر تشغله أكثر من مرة بدون مشاكل.

-- 1) الجداول
create table if not exists public.qattas (
  id          text primary key,           -- رقم القطة (يظهر في رابط اللوحة)
  data        jsonb not null,             -- بيانات القطة كاملة
  edit_hash   text not null,              -- بصمة مفتاح التعديل (المفتاح نفسه ما ينحفظ)
  updated_at  timestamptz not null default now()
);

create table if not exists public.qatta_owners (
  code_hash   text primary key,           -- بصمة رمز الاسترجاع حق المنسق
  data        jsonb not null,             -- قائمة قطات المنسق
  updated_at  timestamptz not null default now()
);

-- 2) قفل الجداول: محد يقرأ أو يكتب فيها مباشرة، كل شي يمر عن طريق الدوال تحت
alter table public.qattas enable row level security;
alter table public.qatta_owners enable row level security;
revoke all on public.qattas from anon, authenticated;
revoke all on public.qatta_owners from anon, authenticated;

-- 3) قراءة قطة برقمها (للوحة المتابعة وللتطبيق). ما ترجع بصمة المفتاح
create or replace function public.get_qatta(p_id text)
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object('data', data, 'updated_at', updated_at) from qattas where id = p_id;
$$;

-- 4) حفظ قطة: أول مرة تنشئها، وبعدها ما يعدلها إلا اللي معه نفس المفتاح
create or replace function public.save_qatta(p_id text, p_key text, p_data jsonb)
returns timestamptz language plpgsql security definer set search_path = public as $$
declare
  h  text := encode(sha256(convert_to(coalesce(p_key, ''), 'UTF8')), 'hex');
  old text;
  ts timestamptz;
begin
  if p_id !~ '^[A-Za-z0-9]{10,40}$' or length(coalesce(p_key, '')) < 20 then raise exception 'bad_request'; end if;
  if pg_column_size(p_data) > 1500000 then raise exception 'too_large'; end if;
  select edit_hash into old from qattas where id = p_id;
  if not found then
    insert into qattas (id, data, edit_hash) values (p_id, p_data, h) returning updated_at into ts;
  elsif old <> h then
    raise exception 'forbidden';
  else
    update qattas set data = p_data, updated_at = now() where id = p_id returning updated_at into ts;
  end if;
  return ts;
end $$;

-- 5) حذف قطة (يحتاج المفتاح)
create or replace function public.delete_qatta(p_id text, p_key text)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  delete from qattas where id = p_id and edit_hash = encode(sha256(convert_to(coalesce(p_key, ''), 'UTF8')), 'hex');
  return found;
end $$;

-- 6) رمز الاسترجاع: يحفظ قائمة قطات المنسق عشان يرجعها في أي جهاز
create or replace function public.save_owner(p_code text, p_data jsonb)
returns void language plpgsql security definer set search_path = public as $$
begin
  if length(coalesce(p_code, '')) < 12 then raise exception 'bad_request'; end if;
  if pg_column_size(p_data) > 500000 then raise exception 'too_large'; end if;
  insert into qatta_owners (code_hash, data) values (encode(sha256(convert_to(p_code, 'UTF8')), 'hex'), p_data)
  on conflict (code_hash) do update set data = excluded.data, updated_at = now();
end $$;

create or replace function public.get_owner(p_code text)
returns jsonb language sql stable security definer set search_path = public as $$
  select data from qatta_owners where code_hash = encode(sha256(convert_to(coalesce(p_code, ''), 'UTF8')), 'hex');
$$;

-- 7) السماح للتطبيق باستخدام الدوال فقط
revoke execute on function public.get_qatta(text), public.save_qatta(text, text, jsonb), public.delete_qatta(text, text),
  public.save_owner(text, jsonb), public.get_owner(text) from public;
grant execute on function public.get_qatta(text), public.save_qatta(text, text, jsonb), public.delete_qatta(text, text),
  public.save_owner(text, jsonb), public.get_owner(text) to anon, authenticated;
