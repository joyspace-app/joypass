set -eu
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq openssh-server >/dev/null
else
  dnf install -y -q openssh-server
fi
modules=$(dirname "$(find /usr/lib /usr/lib64 /lib -name pam_unix.so | head -1)")
mv /stand/libpam_joypass.so "$modules/pam_joypass.so"
sed -i '1a auth [success=done ignore=ignore default=die] pam_joypass.so\nsession required pam_joypass.so' /etc/pam.d/sshd
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication yes\nChallengeResponseAuthentication yes\nLoginGraceTime 45\nMatch User password\n  PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/00-joypass-stand.conf
for user in capybara slow early late1 late2 penalty password other left right; do useradd -m -s /bin/bash "$user"; echo "$user:StandPw-1" | chpasswd; done
