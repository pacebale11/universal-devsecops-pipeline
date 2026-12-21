#!/bin/sh
# Push the image that was scanned, not a rebuild of it: publish.sh image.tar registry/name:tag
# Writes the immutable reference (registry/name@sha256:...) to image-ref.txt.
set -eu
docker load --input "$1"
docker tag devsecops-scan:local "$2"
docker push "$2"
docker inspect --format '{{index .RepoDigests 0}}' "$2" > image-ref.txt
cat image-ref.txt
