from alembic import op

revision = "004"
down_revision = "003"


def upgrade():
    op.execute("""
    create table plans(
      id bigint generated always as identity primary key,
      title text not null, owner text not null, team text not null,
      due date not null, status text not null default 'Planned', created timestamptz default now()
    );
    create table plan_items(plan bigint references plans, observation bigint references observations,
        primary key(plan,observation));
    create index plan_observation on plan_items(observation);
    create table plan_history(id bigint generated always as identity primary key,
        plan bigint references plans, actor text not null, note text not null, at timestamptz default now());
    create table expected_assets(source text,external_id text,name text not null,
        assessed date,primary key(source,external_id));
    """)
