ARG BASE
FROM ${BASE}
COPY --from=joypass /src/target/release/libpam_joypass.so /src/target/release/joypass-agent /src/target/release/joypass-stand /stand/
COPY server.sh start.sh /stand/
RUN sh /stand/server.sh
CMD ["sh", "/stand/start.sh"]
