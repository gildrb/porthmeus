#!/bin/sh
set -eu
cd "$(dirname "$0")/../crates/porthmeus-core"
exec cargo anneal verify --request anneal-request.json "$@"
