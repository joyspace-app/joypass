use crate::facts::Facts;

pub const TITLE: &str = "JoyPass for SSH";

pub const DETAILS: &str = "\
What changes
  JoyPass adds a sign-in step to SSH and turns off SSH password sign-in. \
Press F to see every file and value. Run \"sudo joypass remove\" to undo this.

What could go wrong
  - If JoyPass or your internet connection is down, you cannot start new sessions \
with JoyPass. SSH keys keep working.
  - If you approve a request you did not start, someone else may get in. \
Approve only your own sign-ins.
  - If you lose a device, sign in with your other passkey. If you have none left, \
reconnect JoyPass from your hosting provider's console. We cannot do this for you, \
and neither can anyone pretending to be us.

What we do to prevent problems
  JoyPass checks the SSH settings before applying them and restores the previous \
values if the check fails. Your current session stays open.

What we ask of you
  Make sure you are allowed to change this server and can open its console.

What data is sent
  The server name, account name, your IP address, and JoyPass ID pass through the \
JoyPass service. If you turn on sign-in alerts, the service you choose to receive \
them, such as a messenger, also gets these details. Your passkey never leaves your \
device or your passkey provider.

Responsibility
  JoyPass is free and provided \"as is\", without warranties, as described in the \
license. We work to prevent failures but cannot guarantee that they will never \
happen. To the extent the law allows, we are not liable for losses from using \
JoyPass. This does not limit your legal rights.";

pub fn lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

pub fn head(server_name: &str) -> Vec<String> {
    vec![TITLE.to_owned(), format!("Server: {server_name}")]
}

pub fn consent(facts: &Facts) -> Vec<String> {
    let mut lines = lines(
        "JoyPass will:\n  - let you sign in over SSH with a passkey, no key files to copy or store",
    );
    if facts.password_sign_in_is_on() {
        lines.push("  - turn off SSH password sign-in".to_owned());
    }
    if facts.interactive_sign_in_is_on() {
        lines.push("  - replace other SSH prompts, such as one-time codes".to_owned());
    }
    lines.push("  - keep your SSH keys working".to_owned());
    lines
}
