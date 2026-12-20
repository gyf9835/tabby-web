#!/bin/sh
if [[ -n "$DOCKERIZE_ARGS" ]]; then
    dockerize $DOCKERIZE_ARGS
fi
cd /app
# Quoted, so that an argument with spaces (--note "for the home agent") stays one
/venv/*/bin/python ./manage.py "$@"
