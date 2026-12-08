# WIFINEXUS Local Production Multi-Stage Dockerfile (Java 21 + Local MySQL 8)
# Runs the existing Java 21 REST API, ESP32 TCP Server, and bundled Web Dashboard
# locally inside Docker with zero external cloud or TiDB dependencies.

FROM eclipse-temurin:21-jdk-alpine AS builder
WORKDIR /build

COPY src ./src
COPY resources ./resources
COPY lib ./lib

RUN mkdir -p bin \
    && find src -name "*.java" | sort > sources.txt \
    && javac --release 21 -encoding UTF-8 -cp "lib/*" -d bin @sources.txt \
    && cp -r resources/* bin/ \
    && jar cfe WIFINEXUS.jar com.wifinexus.Main -C bin .

FROM eclipse-temurin:21-jre-alpine AS runtime
RUN apk add --no-cache curl ca-certificates tzdata \
    && addgroup -S wifinexus \
    && adduser -S -G wifinexus wifinexus

WORKDIR /app
COPY --from=builder /build/WIFINEXUS.jar ./WIFINEXUS.jar
COPY --from=builder /build/lib ./lib
COPY web ./web
RUN mkdir -p /app/logs && chown -R wifinexus:wifinexus /app

USER wifinexus

ENV WIFINEXUS_DOCKER_LOCAL=true \
    WIFINEXUS_CLOUD_MODE=false \
    WIFINEXUS_WEB_API_ENABLED=true \
    WIFINEXUS_SOC_WEB_ENABLED=false \
    WIFINEXUS_WEB_API_HOST=0.0.0.0 \
    WIFINEXUS_WEB_API_PORT=8085 \
    WIFINEXUS_TCP_PORT=5000 \
    WIFINEXUS_WEB_API_ALLOWED_ORIGINS=https://udhaya6639tech.github.io,http://127.0.0.1:8085,http://localhost:8085,http://127.0.0.1,http://localhost \
    DB_HOST=mysql \
    DB_PORT=3306 \
    DB_NAME=wifinexus \
    PORT=8085 \
    JAVA_OPTS="-Xms128m -Xmx512m -XX:+UseG1GC"

EXPOSE 8085 5000

HEALTHCHECK --interval=20s --timeout=5s --start-period=25s --retries=5 \
    CMD sh -c 'curl -fsS "http://127.0.0.1:${PORT:-8085}/api/health" > /dev/null || exit 1'

CMD ["sh", "-c", "exec java $JAVA_OPTS -cp WIFINEXUS.jar:lib/* com.wifinexus.Main --api-only"]
