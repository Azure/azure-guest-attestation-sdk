#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Fail if any tracked Rust source file does not start with the MIT header.
# Run from anywhere inside the repository.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

expected=$'// Copyright (c) Microsoft Corporation.\n// Licensed under the MIT License.'
missing=()
while IFS= read -r -d '' file; do
    if [[ "$(head -n 2 -- "$file" | tr -d '\r')" != "$expected" ]]; then
        missing+=("$file")
    fi
done < <(git ls-files -z -- '*.rs')

if ((${#missing[@]})); then
    echo "Missing MIT license header (first two lines must be):"
    echo "$expected"
    echo
    printf '  %s\n' "${missing[@]}"
    exit 1
fi
echo "license headers: OK"
