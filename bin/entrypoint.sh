#!/usr/bin/env sh
# The container's entrypoint: bring the database up to date, then run the command.
#
# Only the web application, the default command, migrates: the fetcher and the maintenance
# commands run beside it and wait for, or refuse, a database it has not migrated yet. Migrations
# run here rather than from the application so that a container which fails to migrate never
# starts serving, and says why.
#
# sh, not bash: the image has no bash.
set -eu

cd /app
if [ "$#" -eq 0 ] || [ "$1" = "serve" ]; then
  echo "dmarc-dashboard: applying database migrations"
  python -m alembic upgrade head
fi

echo "dmarc-dashboard: starting ${1:-serve}"
exec python -m dmarc_dashboard "$@"
