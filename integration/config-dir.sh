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

# Read a file Barnacle may have rewritten as root with mode 0600.
# The host test user cannot open that file directly.
read_ci_file() {
  dir=$1
  name=$2
  docker run --rm -v "$dir":/c:ro alpine:3.25 cat "/c/$name"
}

# Remove a directory that may hold root-owned key files. Barnacle creates
# /config/keys mode 0700, and a save leaves config.json mode 0600. The
# host test user cannot walk that tree or open those files.
remove_ci_dir() {
  dir=$1
  if [ -z "$dir" ] || [ ! -d "$dir" ]; then
    return 0
  fi
  # The mount point itself cannot be removed. Make the tree writable
  # for the test user, including a 0700 keys directory, then delete it.
  docker run --rm -v "$dir":/c alpine:3.25 chmod -R a+rwx /c
  rm -rf "$dir"
}
