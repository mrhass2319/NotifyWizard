# Single image for both roles:
#   docker build -f docker/Dockerfile -t notifywizard .
#   docker run ... notifywizard hub
#   docker run ... notifywizard connector --config /config/connector.toml
FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p notifywizard && cp target/release/notifywizard /notifywizard

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /notifywizard /usr/local/bin/notifywizard
USER nonroot:nonroot
ENV NOTIFYWIZARD_DATA_DIR=/data
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/notifywizard"]
CMD ["hub"]
