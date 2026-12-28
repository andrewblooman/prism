from alembic import context

with context.config.attributes["connection"].begin() as transaction:
    context.configure(connection=transaction.connection)
    context.run_migrations()
