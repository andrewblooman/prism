from alembic import op

revision = "002"
down_revision = "001"


def upgrade():
    op.execute("""
    alter table assets add column critical boolean not null default false,
        add column exposed boolean not null default false;
    create table targets(severity text primary key,days integer not null check(days between 1 and 3650));
    insert into targets values ('Critical',7),('High',30),('Medium',60),('Low',90);
    create table exceptions(id bigint generated always as identity primary key,
        observation bigint not null references observations, reason text not null,
        created timestamptz not null default now(),expires date not null,revoked timestamptz);
    create index exception_lookup on exceptions(observation);
    create table feeds(name text primary key, published date, checked timestamptz, total integer, error text);
    create table kev(cve text primary key,added date not null,action text not null);
    create table epss(cve text primary key,score double precision not null check(score between 0 and 1));
    """)
