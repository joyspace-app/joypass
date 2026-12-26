set -u
bad=0
snap() { (sha256sum /etc/pam.d/sshd /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null; sshd -T) | sha256sum; }
key() { runuser -u capybara -- ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o LogLevel=ERROR capybara@127.0.0.1 echo key-in 2>&1; }
ok() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: $2 / $3"; bad=1; fi; }
for i in $(seq 40); do systemctl is-active ssh ssh.socket 2>/dev/null | grep -qx active && break; sleep 0.5; done
ssh-keygen -A >/dev/null; rm -f /run/nologin
runuser -u capybara -- sh -c 'mkdir -m 700 -p ~/.ssh; ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519; cp ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys'
before=$(snap); ok "key before" "$(key)" key-in
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq /package/joypass.deb >/tmp/i 2>&1 || { tail -5 /tmp/i; echo "FAIL install"; exit 1; }
ok "install leaves SSH alone" "$(snap)" "$before"
echo local > /usr/share/joypass/service
ID=$(/package/joypass-stand id 1)
joypass --owner "$ID" --users capybara --yes > /tmp/s 2>&1; ok "setup" "$?" 0; [ -e /var/lib/joypass/install.json ] || tail -5 /tmp/s
ok "agent" "$(systemctl is-active joypass-agent)" active
ok "SSH changed" "$([ "$(snap)" != "$before" ] && echo yes)" yes
ok "key with JoyPass" "$(key)" key-in
apt-get install -y -qq --reinstall /package/joypass.deb >/tmp/i 2>&1; ok "reinstall" "$?" 0
ok "agent after reinstall" "$(systemctl is-active joypass-agent)" active; ok "key after reinstall" "$(key)" key-in
apt-get remove -y -qq joypass >/tmp/i 2>&1; ok "remove" "$?" 0
ok "SSH is back" "$(snap)" "$before"; ok "key after remove" "$(key)" key-in
ok "nothing left" "$(ls -d /usr/libexec/joypass /etc/joypass /var/lib/joypass /usr/lib/*/security/pam_joypass.so 2>/dev/null)" ""
exit $bad
