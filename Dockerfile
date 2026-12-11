FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/service .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/service /service
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/service"]
