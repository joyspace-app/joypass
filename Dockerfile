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

FROM build AS package-build
RUN apt-get install -y -qq dpkg-dev >/dev/null && sh package/debian/build

FROM scratch AS package
COPY --from=package-build /package/joypass.deb /

FROM scratch AS package-test
COPY --from=build /src/target/release/joypass-stand /

FROM source AS page
RUN cargo build --profile page --offline --locked --target wasm32-unknown-unknown -p joypass-page
RUN mkdir /page && cp page/* /page/ && cp target/wasm32-unknown-unknown/page/joypass_page.wasm /page/joypass.wasm
RUN cd /page && release=$(sed -n 's/^version = "\(.*\)"/\1/p' /src/Cargo.toml | head -1) && [ -n "$release" ] \
  && sed -i "s/>vVERSION</>v$release</" docs.html && sed 's/&/\&amp;/g; s/</\&lt;/g' task.txt > /tmp/task \
  && sed -i -e '/^TASK$/{r /tmp/task' -e 'd}' index.html docs.html && rm task.txt \
  && grep -q ">v$release<" docs.html && grep -qxF "$(head -1 /tmp/task)" index.html && grep -qxF "$(head -1 /tmp/task)" docs.html \
  && ! grep -qE "vVERSION|^TASK$" index.html docs.html
RUN cd /page && version=$(cat * | sha256sum | cut -c1-12) \
  && sed -i "s#\"/joypass.wasm\"#\"/joypass.wasm?v=$version\"#" app.js \
  && sed -i "s#from \"/tabs.js\"#from \"/tabs.js?v=$version\"#" app.js docs.js \
  && sed -i -E "s#(href|src)=\"/([a-z0-9-]+\.(js|css|svg))\"#\1=\"/\2?v=$version\"#g" index.html docs.html \
  && grep -q "wasm?v=$version" app.js && grep -q "tabs.js?v=$version" app.js && grep -q "tabs.js?v=$version" docs.js && grep -q "app.js?v=$version" index.html && grep -q "style.css?v=$version" index.html \
  && grep -q "docs.js?v=$version" docs.html && grep -q "docs.css?v=$version" docs.html

FROM source AS test
CMD ["sh", "-c", "cargo fmt --check && cargo clippy --offline --locked --all-targets -- -D warnings && cargo test --offline --locked"]
