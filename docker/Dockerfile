# Single image for both roles:
#   docker build -f docker/Dockerfile -t notifywizard .
#   docker run ... notifywizard hub
#   docker run ... notifywizard connector --config /config/connector.toml
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p notifywizard && cp target/release/notifywizard /notifywizard

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /notifywizard /usr/local/bin/notifywizard
USER nonroot:nonroot
ENV NOTIFYWIZARD_DATA_DIR=/data
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/notifywizard"]
CMD ["hub"]
