FROM maven:3.8.4-openjdk-8 AS builder
WORKDIR /app
COPY pom.xml .
RUN mvn dependency:go-offline -q
COPY src ./src
RUN mvn clean package -q -DskipTests

FROM eclipse-temurin:8-jre
WORKDIR /app
RUN mkdir -p logs

# 취약한 JVM 옵션: com.sun.jndi.ldap.object.trustURLCodebase=true (Java 8u191 이전 기본값)
# Java 8u191+ 에서는 명시적으로 활성화 필요
ENV JAVA_OPTS="-Dcom.sun.jndi.ldap.object.trustURLCodebase=true \
               -Dcom.sun.jndi.rmi.object.trustURLCodebase=true \
               -Dcom.sun.jndi.cosnaming.object.trustURLCodebase=true"

COPY --from=builder /app/target/log4shell-lab.jar .
COPY --from=builder /app/target/libs ./libs

EXPOSE 8080

CMD java $JAVA_OPTS -cp "log4shell-lab.jar:libs/*" com.lab.VulnerableLogServer
