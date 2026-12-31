#!/usr/bin/env bash
# Build (if needed) and run WildBot in Docker, persisting scan outputs locally.
set -euo pipefail

IMAGE="${WILDBOT_DOCKER_IMAGE:-wildbot:local}"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "Building Docker image '$IMAGE'..."
  docker build -t "$IMAGE" .
fi

mkdir -p "$HOME/.wildbot/scans" "$HOME/.config/wildbot"

docker run --rm -it \
  -v "$HOME/.wildbot/scans:/root/.wildbot/scans" \
  -v "$HOME/.config/wildbot:/root/.config/wildbot" \
  "$IMAGE" "$@"
