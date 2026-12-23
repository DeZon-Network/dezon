FROM debian:bookworm-slim AS deps
WORKDIR /deps
RUN apt-get update && apt-get download libc6-dev libc6 linux-libc-dev libssl3 libssl-dev libgcc-12-dev libgcc-s1 && for file in *.deb; do dpkg-deb -x "$file" /libroot; done
FROM scratch
COPY --from=deps /libroot/ /
