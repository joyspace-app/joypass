set -eu
ssh-keygen -A >/dev/null
mkdir -p /run/sshd /run/joypass /etc/joypass
rm -f /run/nologin
rm -rf /proof/*
chmod 1777 /proof
while [ ! -s /keys/id.pub ]; do sleep 0.2; done
install -d -m 0700 -o capybara -g capybara /home/capybara/.ssh
install -m 0600 -o capybara -g capybara /keys/id.pub /home/capybara/.ssh/authorized_keys
owner=$(/stand/joypass-stand id 1)
server=$(head -c 32 /dev/urandom | od -An -v -tu1 | tr -s ' \n' ',' | sed 's/^,//; s/,$//')
users=
for user in capybara slow early late1 late2 penalty password ghost left right; do users="$users\"$user\": [\"$owner\"], "; done
printf '{"server_id": [%s], "server_name": "%s", "users": {%s}, "continue_seconds": 25, "passkey_seconds": 32, "waiting_places": 60}\n' "$server" "$STAND_NAME" "${users%, }" > /etc/joypass/config.json
/stand/joypass-agent &
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
