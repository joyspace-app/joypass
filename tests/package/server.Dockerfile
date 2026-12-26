ARG BASE
FROM ${BASE}
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv openssh-server openssh-client sudo >/dev/null && (systemctl enable ssh 2>/dev/null || true) && (id ubuntu >/dev/null 2>&1 && userdel -r ubuntu 2>/dev/null; useradd -m -s /bin/bash capybara)
CMD ["/lib/systemd/systemd"]
