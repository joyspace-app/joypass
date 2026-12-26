#!/bin/sh
set -eu
base=${1:?usage: run.sh debian:12}
cd "$(dirname "$0")"
work=$(mktemp -d)
name=joypass-package-$(echo "$base" | tr ':.' '--')
trap 'docker rm -f "$name" > /dev/null 2>&1; rm -rf "$work"' EXIT
docker build -q --target package --output "$work" ../.. > /dev/null
docker build -q --target package-test --output "$work" ../.. > /dev/null
docker build -q --build-arg BASE="$base" -t "$name" -f server.Dockerfile . > /dev/null
docker run -d --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock --name "$name" -v "$work:/package:ro" "$name" > /dev/null
docker cp -q check.sh "$name:/check.sh"
docker exec "$name" bash /check.sh
