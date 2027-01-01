FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /nasbox .

FROM alpine:3.22
RUN apk add --no-cache mailcap tzdata ffmpeg
COPY --from=build /nasbox /nasbox
USER 1000:1000
EXPOSE 8080
HEALTHCHECK CMD wget -qO- http://127.0.0.1:8080/api/v1/ping || exit 1
ENTRYPOINT ["/nasbox"]
