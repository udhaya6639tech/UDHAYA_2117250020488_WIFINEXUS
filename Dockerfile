# WIFINEXUS Production Multi-Stage Dockerfile
# Builds the existing Java 21 backend cleanly without modifying Swing desktop features
# and runs it in headless Cloud REST API mode (--api-only).
#
# Memory tuned (-Xms64m -Xmx256m) for 512 MB cloud tiers (Render Free / Railway Free).
# Provide database and bridge secrets strictly via environment variables at runtime.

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
RUN apk add --no-cache curl ca-certificates \
    && addgroup -S wifinexus \
    && adduser -S -G wifinexus wifinexus

WORKDIR /app
COPY --from=builder /build/WIFINEXUS.jar ./WIFINEXUS.jar
COPY --from=builder /build/lib ./lib
RUN chown -R wifinexus:wifinexus /app

USER wifinexus

ENV WIFINEXUS_CLOUD_MODE=true \
    WIFINEXUS_WEB_API_ENABLED=true \
    WIFINEXUS_WEB_API_HOST=0.0.0.0 \
    WIFINEXUS_WEB_API_ALLOWED_ORIGINS=https://udhaya6639tech.github.io,http://127.0.0.1,http://localhost \
    PORT=8085 \
    JAVA_OPTS="-Xms64m -Xmx256m -XX:+UseSerialGC"

EXPOSE 8085

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD sh -c 'curl -fsS "http://127.0.0.1:${PORT:-8085}/api/health" > /dev/null || exit 1'

CMD ["sh", "-c", "exec java $JAVA_OPTS -cp WIFINEXUS.jar:lib/* com.wifinexus.Main --api-only"]
