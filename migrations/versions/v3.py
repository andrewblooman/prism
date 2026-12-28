from alembic import op

revision = "003"
down_revision = "002"


def upgrade():
    op.execute("""
    ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_source_check;
    CREATE TABLE schedules(source text primary key, hour int check(hour between 0 and 23),
        paused boolean not null default false, expires date);
    ALTER TABLE assets ADD COLUMN owner text not null default '',
        ADD COLUMN team text not null default '', ADD COLUMN business_unit text not null default '',
        ADD COLUMN environment text not null default '', ADD COLUMN tags text not null default '',
        ADD COLUMN cloud_tags text not null default '';
    ALTER TABLE observations ADD COLUMN cvss float, ADD COLUMN guidance text, ADD COLUMN software text;
    CREATE TABLE ownership_rules(id bigint generated always as identity primary key,
        selector text not null, pattern text not null, properties jsonb not null);
    """)
