FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod main.go ./
COPY internal ./internal
COPY fixtures/*.pcap ./fixtures/
RUN CGO_ENABLED=0 go build -trimpath -o /packetatlas .

FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark && rm -rf /var/lib/apt/lists/*
WORKDIR /demo
COPY --from=build /packetatlas /usr/local/bin/packetatlas
COPY fixtures/*.pcap ./fixtures/
USER 65534:65534
ENTRYPOINT ["packetatlas"]
CMD ["compare","--baseline","fixtures/baseline.pcap","--candidate","fixtures/candidate.pcap"]
