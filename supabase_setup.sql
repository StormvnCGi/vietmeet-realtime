-- Chạy đoạn SQL này 1 lần trong Supabase -> SQL Editor -> New query -> Run

create table if not exists public.managers (
  id uuid primary key default gen_random_uuid(),
  username text unique not null,
  display_name text not null,
  password_hash text not null,
  role text not null default 'manager',
  created_at timestamptz not null default now()
);

create table if not exists public.meetings (
  id uuid primary key default gen_random_uuid(),
  room_code text unique not null,
  title text not null,
  scheduled_at timestamptz not null,
  duration_minutes int not null default 60,
  status text not null default 'scheduled',
  require_approval boolean not null default true,
  host_username text not null,
  host_name text not null,
  created_at timestamptz not null default now()
);

-- Bật Row Level Security (chỉ server dùng service_role/secret key mới đọc ghi được)
alter table public.managers enable row level security;
alter table public.meetings enable row level security;
