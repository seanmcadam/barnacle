#!/bin/sh
# Copy the integration fixture into a writable directory and export
# CI_CONFIG_DIR. Barnacle creates /config/keys on boot and saves by
# renaming config.json. Mounting the git fixture read-only makes that
# mkdir fail and the process exit. The copy keeps the fixture unchanged.
prepare_ci_config() {
  CI_CONFIG_DIR=$(mktemp -d)
  export CI_CONFIG_DIR
  cp integration/config/config.json "$CI_CONFIG_DIR/config.json"
}

# Hand a bind mount to the image user (barnacle, UID/GID 10001). The
# container is no longer root, so a directory owned by the test user
# would refuse writes of config.json mode 0600 and keys mode 0700.
own_ci_dir() {
  dir=$1
  docker run --rm -v "$dir":/c alpine:3.25 chown -R 10001:10001 /c
}

# Read a file Barnacle may have rewritten as UID 10001 with mode 0600.
# The host test user cannot open that file directly.
read_ci_file() {
  dir=$1
  name=$2
  docker run --rm -v "$dir":/c:ro alpine:3.25 cat "/c/$name"
}

# Remove a directory that may hold key files owned by UID 10001. Barnacle
# creates /config/keys mode 0700, and a save leaves config.json mode 0600.
# The host test user cannot walk that tree or open those files.
remove_ci_dir() {
  dir=$1
  if [ -z "$dir" ] || [ ! -d "$dir" ]; then
    return 0
  fi
  # The mount point itself cannot be removed. Hand the tree back to the
  # test user, including a 0700 keys directory, then delete it. /tmp is
  # sticky, so a directory still owned by UID 10001 cannot be removed
  # by the host user even after chmod.
  docker run --rm -v "$dir":/c alpine:3.25 \
    sh -c "chmod -R a+rwx /c && chown -R $(id -u):$(id -g) /c"
  rm -rf "$dir"
}
