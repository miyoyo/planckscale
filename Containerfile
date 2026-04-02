FROM alpine:latest
COPY planckscale /planckscale
WORKDIR /data
ENTRYPOINT ["/planckscale"]
