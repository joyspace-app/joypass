FROM rust:1.100-slim AS toolchain
RUN rustup component add clippy rustfmt && rustup target add wasm32-unknown-unknown

FROM ubuntu:20.04 AS source
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc libc6-dev libpam0g-dev ca-certificates >/dev/null
COPY --from=toolchain /usr/local/cargo /usr/local/cargo
COPY --from=toolchain /usr/local/rustup /usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /src
COPY . .
RUN cargo fetch --locked

FROM source AS build
RUN cargo build --release --offline --locked

FROM source AS page
RUN cargo build --profile page --offline --locked --target wasm32-unknown-unknown -p joypass-page
RUN mkdir /page && cp page/* /page/ && cp target/wasm32-unknown-unknown/page/joypass_page.wasm /page/joypass.wasm

FROM source AS test
CMD ["sh", "-c", "cargo fmt --check && cargo clippy --offline --locked --all-targets -- -D warnings && cargo test --offline --locked"]
