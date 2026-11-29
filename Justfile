default:
    @echo "No default task specified"
    just --list

dkc:
    docker pull ghcr.io/leoborai/dkc:latest
    docker run -it --rm \
        -v $(pwd):/app \
        -w /app \
        ghcr.io/leoborai/dkc:latest

# Tests run with nextest, not `cargo test`.
test:
    cargo nextest run --workspace --all-features
    cargo nextest run --workspace

fmt:
    cargo fmt --all
    cargo clippy --workspace --all-targets --all-features

# Audit dependencies: advisories, licenses, bans, sources.
deny:
    cargo deny check
