from alembic import op

revision = "001"
down_revision = None


def upgrade():
    op.execute("""
    CREATE TABLE IF NOT EXISTS sync(source text primary key,stamp text,error text);
    CREATE TABLE IF NOT EXISTS connectors(source text primary key,encrypted bytea not null,updated_at timestamptz not null default now());
    CREATE TABLE assets (
      id bigint generated always as identity primary key, source text not null, external_id text not null,
      name text not null, area text not null, platform text not null, canonical text,
      unique(source,external_id));
    CREATE TABLE observations (
      id bigint generated always as identity primary key,asset_id bigint references assets not null,
      external_id text not null, code text not null, title text not null,severity text not null,
      component text,detail text,first_seen timestamptz not null default now(),last_seen timestamptz not null default now(),
      state text not null default 'Open',resolved_at timestamptz,unique(asset_id,external_id));
    CREATE TABLE events(id bigint generated always as identity primary key, observation bigint references observations,
      state text not null,at timestamptz default now());
    CREATE INDEX event_lookup ON events(observation,at);
    CREATE TABLE runs(id bigint generated always as identity primary key,source text,started timestamptz default now(),
      finished timestamptz,result text default 'Running',total int);
    CREATE TABLE audit(id bigint generated always as identity primary key,source text,action text,at timestamptz default now());
    """)
