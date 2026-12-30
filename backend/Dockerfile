# ---- build
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q -DskipTests package && cp target/backend-*.jar /app.jar

# ---- run (non-root, JRE only)
FROM eclipse-temurin:17-jre
RUN groupadd --system cg && useradd --system --gid cg --home /app cg  && mkdir -p /data/geoip && chown cg:cg /data/geoip
WORKDIR /app
COPY --from=build /app.jar /app/app.jar
USER cg
EXPOSE 8080
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75"
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
