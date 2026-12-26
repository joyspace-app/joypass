ARG BASE
FROM ${BASE}
COPY --from=joypass /src/target/release/libpam_joypass.so /src/target/release/joypass-agent /src/target/release/joypass-setup /src/target/release/joypass-stand /src/package/joypass /stand/
COPY server.sh start.sh systemctl approve snapshot /stand/
RUN sh /stand/server.sh
CMD ["sh", "/stand/start.sh"]
