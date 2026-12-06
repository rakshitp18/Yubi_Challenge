# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# Stage 1: build and test the Spring Boot fat JAR with Maven on JDK 17.
# ---------------------------------------------------------------------------
FROM maven:3.9.9-eclipse-temurin-17 AS builder
WORKDIR /build
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
COPY tests ./tests
RUN mvn -B clean package

# ---------------------------------------------------------------------------
# Stage 2: minimal JRE runtime, non-root, offline (no network at run time).
# ---------------------------------------------------------------------------
FROM eclipse-temurin:17-jre AS runtime
ENV YUBI_MODEL_DIR=/app/artifacts \
    YUBI_POLICY_PATH=/app/config/policies.yaml \
    HOST=0.0.0.0 \
    PORT=8000
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin auditor
WORKDIR /app
COPY --from=builder /build/target/yubi-voice-auditor.jar /app/app.jar
COPY src/main/resources/policies.yaml /app/config/policies.yaml
COPY data ./data
# Bake the deterministic Tier-2 model into the image (compile-time, not run-time cost).
RUN java -jar /app/app.jar train > /dev/null && mkdir -p reports && chown -R auditor:auditor /app
USER auditor
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD bash -c "exec 3<>/dev/tcp/127.0.0.1/8000 && printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3 && grep -q '200' <&3" || exit 1
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
# Default: sample-data audit + 100k-call benchmark + report. Use `serve` for the API and React console.
CMD ["all"]
