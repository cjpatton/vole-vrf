#!/bin/sh
# Copyright (c) 2026 The vole-vrf Authors
# SPDX-License-Identifier: BSD-3-Clause

set -eu
cd "$(dirname "$0")"
rev=1d8330979cb467c54edac43ffe695da249fa3417
cache=".cache/$rev"
src="$cache/faest"
build="$cache/build"

if [ ! -d "$src/.git" ]; then
    git clone --quiet --no-checkout https://github.com/faest-sign/faest-arch-opt.git "$src"
fi
git -C "$src" checkout --quiet --detach "$rev"
if ! cmp -s sign-empty.cpp "$src/sign-empty.cpp"; then
    cp sign-empty.cpp "$src/"
fi
target="executable('sign-empty', 'sign-empty.cpp', dependencies: faest_dep)"
if ! grep -Fxq "$target" "$src/meson.build"; then
    echo "$target" >> "$src/meson.build"
fi
if [ ! -f "$build/build.ninja" ]; then
    meson setup "$build" "$src"
fi
meson compile -C "$build" sign-empty

file=faest-128f-empty.sig
"$build/sign-empty" > "$build/$file"
expected=b1c43e2432a682e749e9277f1db146c319c7b27ffb9c73769ae8c57e9bf1e9b3
echo "$expected  $build/$file" | shasum -a 256 -c -
mv "$build/$file" "$file"
