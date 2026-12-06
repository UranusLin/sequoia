# Build: docker build -t sequoia-relayer relayer/
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /relayer .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /relayer /relayer
USER nonroot:nonroot
EXPOSE 8090
ENV RELAYER_LISTEN=0.0.0.0:8090
ENTRYPOINT ["/relayer"]
