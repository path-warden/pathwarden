#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
docker build --pull --tag pathwarden-okta-emulator:fixture -f emulator.Dockerfile .
docker build --pull --tag pathwarden-okta-scim:fixture -f scim.Dockerfile .
