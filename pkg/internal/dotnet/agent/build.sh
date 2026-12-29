#!/bin/sh
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# Builds the files in ../embedded. Requires the .NET SDK 8 or newer, clang and lld.
set -eu
cd "$(dirname "$0")"
output=$(mktemp -d)
trap 'rm -rf "$output"' EXIT

dotnet build OpenTelemetry.Obi.Agent.csproj --nologo -v quiet -c Release --artifacts-path "$output/artifacts" -o "$output"
mkdir -p ../embedded
cp "$output/OpenTelemetry.Obi.Agent.dll" ../embedded/agent.dll

build_profiler() {
	clang --target="$1-linux-gnu" -std=gnu11 -Os -Wall -Wextra -Werror -Wno-initializer-overrides \
		-fPIC -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
		-fvisibility=hidden -nostdlib -shared -fuse-ld=lld -Wl,--build-id=none,-z,relro,-z,noexecstack,-s \
		-o "../embedded/profiler_$2.so" profiler.c $3
}
build_profiler x86_64 amd64 ""
build_profiler aarch64 arm64 -mno-outline-atomics
chmod 644 ../embedded/*
