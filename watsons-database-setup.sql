-- Watson's reservations: complete Supabase setup.
-- Safe to run more than once. Run the whole script in Supabase > SQL Editor.

-- 1. Tables ------------------------------------------------------------
create table if not exists outlets (id text primary key, name text not null, email text);

create table if not exists staff (
  user_id uuid primary key references auth.users(id) on delete cascade,
  outlet_id text references outlets(id),
  role text not null check (role in ('head_office','outlet_admin'))
);

create table if not exists reservations (
  id uuid primary key default gen_random_uuid(),
  booking_code text unique,
  outlet_id text not null references outlets(id),
  name text not null, email text not null default '',
  phone text not null, alt_phone text,
  date date not null, slot text not null,
  pax int not null check (pax between 1 and 8),
  occasion text not null,
  details jsonb default '{}',
  guest_notes text, staff_notes text, table_no text,
  status text not null default 'Pending',
  payment_method text, amount int not null,
  created_at timestamptz default now()
);
alter table reservations
  add column if not exists redeemed_at timestamptz,
  add column if not exists confirmed_by text,
  add column if not exists confirmed_at timestamptz,
  add column if not exists redeemed_by text,
  add column if not exists cancelled_by text;

create table if not exists inventory (
  id uuid primary key default gen_random_uuid(),
  outlet_id text not null references outlets(id),
  item text not null, category text,
  qty int default 0, unit text, reorder_at int default 0
);

create table if not exists blocks (
  id uuid primary key default gen_random_uuid(),
  outlet_id text not null references outlets(id),
  date date not null, table_no text not null, reason text,
  unique (outlet_id, date, table_no)
);

create table if not exists email_log (
  id uuid primary key default gen_random_uuid(),
  booking_code text, outlet_id text references outlets(id),
  to_email text, kind text, subject text, body text,
  created_at timestamptz default now()
);

create table if not exists activity_log (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz default now(),
  user_id uuid, user_email text, outlet_id text,
  action text not null, detail text
);

-- 2. Outlets ------------------------------------------------------------
insert into outlets (id, name, email) values
('uls','Ulsoor','ulsoor@watsons.org.in'),
('vas','Vasanth Nagar','vasanthnagar@watsons.org.in'),
('ind','Indiranagar','indiranagar@watsons.org.in'),
('che','Chennai (T Nagar)','Tnagar@watsons.org.in'),
('koc','Kochi','watsons.kochi@watsons.org.in')
on conflict (id) do update set name = excluded.name, email = excluded.email;

-- 3. Access rules ---------------------------------------------------------
create or replace function is_staff_for(o text) returns boolean
language sql security definer stable set search_path = public as $$
  select exists (select 1 from staff s
    where s.user_id = auth.uid() and (s.role = 'head_office' or s.outlet_id = o));
$$;
grant execute on function is_staff_for(text) to authenticated;

alter table outlets enable row level security;
alter table staff enable row level security;
alter table reservations enable row level security;
alter table inventory enable row level security;
alter table blocks enable row level security;
alter table email_log enable row level security;
alter table activity_log enable row level security;

drop policy if exists read_outlets on outlets;
create policy read_outlets on outlets for select using (true);

drop policy if exists own_staff_row on staff;
create policy own_staff_row on staff for select to authenticated using (user_id = auth.uid());

drop policy if exists guest_insert on reservations;
create policy guest_insert on reservations for insert to anon with check (status = 'Pending');
drop policy if exists staff_read on reservations;
create policy staff_read on reservations for select to authenticated using (is_staff_for(outlet_id));
drop policy if exists staff_update on reservations;
create policy staff_update on reservations for update to authenticated using (is_staff_for(outlet_id));
drop policy if exists staff_insert on reservations;
create policy staff_insert on reservations for insert to authenticated with check (is_staff_for(outlet_id));

drop policy if exists staff_inventory on inventory;
create policy staff_inventory on inventory for all to authenticated using (is_staff_for(outlet_id));
drop policy if exists staff_blocks on blocks;
create policy staff_blocks on blocks for all to authenticated using (is_staff_for(outlet_id));
drop policy if exists staff_mail on email_log;
create policy staff_mail on email_log for all to authenticated using (is_staff_for(outlet_id));
drop policy if exists log_insert on activity_log;
create policy log_insert on activity_log for insert to authenticated with check (user_id = auth.uid());
drop policy if exists log_read on activity_log;
create policy log_read on activity_log for select to authenticated using (is_staff_for(outlet_id));

-- 4. Booking day rules (guests only; staff bookings are exempt) ------------
create or replace function check_booking_rules() returns trigger as $$
declare d int := extract(dow from new.date); t time := new.slot::time;
begin
  if auth.uid() is not null and is_staff_for(new.outlet_id) then return new; end if;
  if d = 3 and t > time '18:00' then raise exception 'Wednesday bookings are taken until 6 PM'; end if;
  if d in (5,6) then
    if t > time '18:00' then raise exception 'Friday and Saturday bookings are taken until 6 PM'; end if;
    if new.pax % 2 <> 0 then raise exception 'Friday and Saturday are for couples only'; end if;
  end if;
  if d = 0 and t > time '20:00' then raise exception 'Sunday bookings are taken until 8 PM'; end if;
  return new;
end $$ language plpgsql;
drop trigger if exists booking_rules on reservations;
create trigger booking_rules before insert on reservations
for each row execute function check_booking_rules();

-- 5. Staff logins -----------------------------------------------------------
-- First create each user in Authentication > Users > Add user
-- (tick "Auto Confirm User"), then run this block to give them access.
insert into staff (user_id, outlet_id, role)
select u.id, v.outlet, v.role
from auth.users u
join (values
  ('murali.dg@shiltonhospitality.com', null::text, 'head_office'),
  ('ulsoor@watsons.org.in',        'uls', 'outlet_admin'),
  ('vasanthnagar@watsons.org.in',  'vas', 'outlet_admin'),
  ('indiranagar@watsons.org.in',   'ind', 'outlet_admin'),
  ('tnagar@watsons.org.in',        'che', 'outlet_admin'),
  ('watsons.kochi@watsons.org.in', 'koc', 'outlet_admin')
) as v(email, outlet, role) on lower(u.email) = lower(v.email)
on conflict (user_id) do update set outlet_id = excluded.outlet_id, role = excluded.role;

select u.email, s.role, s.outlet_id from staff s join auth.users u on u.id = s.user_id order by s.outlet_id nulls first;

-- 6. Online payment (Razorpay) ---------------------------------------------
alter table reservations
  add column if not exists razorpay_order_id text unique,
  add column if not exists razorpay_payment_id text;
