# Two images from one module:
#   docker build --target relayer -t sequoia-relayer relayer/
#   docker build --target funder  -t sequoia-funder  relayer/
# Both are static binaries (CGO_ENABLED=0) running as nonroot on distroless.
# State files (budget, funded identities) go to /data: mount a volume there.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/relayer . && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/funder ./cmd/funder && \
    mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot AS relayer
COPY --from=build /out/relayer /relayer
COPY --from=build --chown=nonroot:nonroot /out/data /data
USER nonroot:nonroot
EXPOSE 8090
ENV RELAYER_LISTEN=0.0.0.0:8090 RELAYER_STATE_FILE=/data/relayer-budget.json
VOLUME /data
ENTRYPOINT ["/relayer"]

FROM gcr.io/distroless/static-debian12:nonroot AS funder
COPY --from=build /out/funder /funder
COPY --from=build --chown=nonroot:nonroot /out/data /data
USER nonroot:nonroot
EXPOSE 8091
ENV FUNDER_LISTEN=0.0.0.0:8091 FUNDER_STATE_FILE=/data/funder-state.json
VOLUME /data
ENTRYPOINT ["/funder"]
