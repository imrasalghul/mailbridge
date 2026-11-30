#!/bin/sh
printf '%s\n' "$*" >> invocations
case "$*" in
  *'r2 bucket create'*) echo 'Already exists' >&2; exit 1 ;;
  *'secret put'*) cat >> uploads ;;
esac
