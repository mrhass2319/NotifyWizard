# Single image for both roles:
#   docker build -f docker/Dockerfile -t arr-apprise .
#   docker run ... arr-apprise hub
#   docker run ... arr-apprise connector --config /config/connector.toml
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p arr-apprise && cp target/release/arr-apprise /arr-apprise

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /arr-apprise /usr/local/bin/arr-apprise
USER nonroot:nonroot
ENV ARR_APPRISE_DATA_DIR=/data
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/arr-apprise"]
CMD ["hub"]
