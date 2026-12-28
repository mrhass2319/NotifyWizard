# Build:  docker build -f docker/Dockerfile --build-arg BIN=arr-apprise-hub -t arr-apprise-hub .
#         docker build -f docker/Dockerfile --build-arg BIN=arr-apprise-connector -t arr-apprise-connector .
FROM rust:1-bookworm AS build
ARG BIN=arr-apprise-hub
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin "$BIN" && cp "target/release/$BIN" /app

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /app /app
USER nonroot:nonroot
ENV ARR_APPRISE_DATA_DIR=/data
VOLUME ["/data"]
ENTRYPOINT ["/app"]
