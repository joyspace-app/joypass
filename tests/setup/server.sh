set -eu
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq openssh-server sudo ca-certificates >/dev/null
else
  dnf install -y -q openssh-server sudo ca-certificates
fi
chmod 0755 /stand/*
modules=$(dirname "$(find /usr/lib /usr/lib64 /lib -name pam_unix.so | head -1)")
mv /stand/libpam_joypass.so "$modules/pam_joypass.so"
mkdir -p /usr/libexec/joypass
mv /stand/joypass-agent /stand/joypass-setup /usr/libexec/joypass/
mv /stand/joypass /usr/sbin/joypass
mv /stand/systemctl "$(command -v systemctl || echo /usr/bin/systemctl)"
if id ubuntu >/dev/null 2>&1; then userdel -r ubuntu 2>/dev/null; fi
for user in capybara deploy quokka; do useradd -m -s /bin/bash "$user"; echo "$user:StandPw-1" | chpasswd; done
echo root:StandPw-1 | chpasswd
useradd -r -s /usr/sbin/nologin robot
echo 'capybara ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/capybara
chmod 0440 /etc/sudoers.d/capybara
