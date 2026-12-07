set shell := ["bash", "-euo", "pipefail", "-c"]
dyn := env('DYN', 'mise exec -- dyn')

deps:
    {{dyn}} get

check:
    {{dyn}} check .

vet:
    {{dyn}} vet .

test:
    {{dyn}} test core

build:
    mkdir -p build
    {{dyn}} build . --output build/dial

release:
    mkdir -p build
    {{dyn}} build . --release --output build/dial

fmt:
    {{dyn}} fmt .

site:
    mkdir -p build
    {{dyn}} build site --release --output build/dial-site
    ./build/dial-site . build/site

verify: vet test release
    ./scripts/smoke.sh ./build/dial
