#!/usr/bin/env bash
# Helm appends the chart name to the destination on push (but not on pull).
set -euo pipefail
archive=${1:?usage: publish-chart-oci.sh CHART.tgz OCI_PARENT}
parent=${2:?missing parent repository}
meta=$(helm show chart "$archive")
name=$(awk '$1=="name:" {print $2}' <<< "$meta")
version=$(awk '$1=="version:" {print $2}' <<< "$meta")
[[ $(basename "$archive") == "$name-$version.tgz" ]] || { echo 'chart metadata/filename mismatch' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
ref="oci://$parent/$name"
if helm pull "$ref" --version "$version" --destination "$work" 2>"$work/error"; then
    cmp "$archive" "$work/$name-$version.tgz" || { echo "conflicting chart $ref:$version" >&2; exit 1; }
    echo "already published: $ref:$version"
else
    grep -Eiq 'manifest_unknown|manifest unknown|404 Not Found|: not found$' "$work/error" || { cat "$work/error" >&2; exit 1; }
    helm push "$archive" "oci://$parent"
fi
