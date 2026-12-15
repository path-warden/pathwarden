ARG PATHWARDCTL_IMAGE
FROM ${PATHWARDCTL_IMAGE} AS cli
FROM golang:1.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/sso-controller .
FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/sso-controller /sso-controller
COPY --from=cli /usr/local/bin/pathwardctl /usr/local/bin/pathwardctl
USER nonroot:nonroot
ENTRYPOINT ["/sso-controller"]
