#!/bin/sh
set -eu
docker version --format '{{.Server.Version}}' >/dev/null
export COMPOSE_PROJECT_NAME="patchtrace-lab-$$"
cleanup() {
    docker compose down --timeout 2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p out
docker compose config --format json > out/compose.json
docker compose build lab
image_id=$(docker image inspect --format '{{.Id}}' patchtrace-lab:local)
docker compose up --wait --wait-timeout 30 lab
container=$(docker compose ps -q lab)
"${PYTHON:-python3.12}" -m patchtrace verify-container "$container" "$image_id" > out/runtime.json
docker compose exec -T lab timeout 120 python -m patchtrace \
    --db /tmp/evidence.sqlite benchmark --runs 3 --simulate-deployment
docker compose exec -T lab python -m patchtrace --db /tmp/evidence.sqlite \
    report --format json > out/container-evidence.json
printf '%s\n' "$image_id" > out/image-id.txt
