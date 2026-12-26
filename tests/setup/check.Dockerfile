FROM debian:13
RUN apt-get update -qq && apt-get install -y -qq iproute2 openssh-client python3 tmux >/dev/null
COPY --from=joypass /src/target/release/joypass-stand /stand/
COPY check.py /stand/
CMD ["python3", "-I", "/stand/check.py"]
