set -eu
ssh-keygen -A >/dev/null
mkdir -p /run/sshd /usr/share/joypass
echo "${SERVICE:-local}" > /usr/share/joypass/service
rm -f /run/nologin
while [ ! -s /keys/id.pub ]; do sleep 0.2; done
if [ "${SERVICE:-}" ]; then
  if command -v update-ca-certificates >/dev/null; then
    cp /keys/ca.pem /usr/local/share/ca-certificates/joypass-test.crt
    update-ca-certificates >/dev/null
  else
    cp /keys/ca.pem /etc/pki/ca-trust/source/anchors/joypass-test.pem
    update-ca-trust
  fi
fi
for user in capybara quokka; do
  install -d -m 0700 -o "$user" -g "$user" "/home/$user/.ssh"
  install -m 0600 -o "$user" -g "$user" /keys/id.pub "/home/$user/.ssh/authorized_keys"
done
[ -e /etc/ssh/sshd_config.d/50-cloud-init.conf ] || printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/50-cloud-init.conf
/usr/sbin/sshd -D -e &
echo $! > /stand/sshd.pid
wait
