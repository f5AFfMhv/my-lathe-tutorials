FROM golang:1.25.5

USER root

RUN apt-get update && apt-get install -y socat \
    && go install github.com/devenjarvis/lathe@latest

COPY tutorials /root/.lathe/tutorials
COPY entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh

WORKDIR /root/.lathe

EXPOSE 4243

ENTRYPOINT [ "/entrypoint.sh" ]
