# Update Wulfwall

Open **Settings → Updates** to see the running desktop version, the installed Debian package version and the version of each reachable server agent. Older agents installed before version reporting show **Legacy agent (version unavailable)**.

## Desktop

**Check for desktop updates at startup** is enabled by default. When an update is available, the status bar button opens **Settings → Updates**. You can turn startup checks off there and use **Check for desktop update** at any time.

Choose **Install update and restart** to download the matching package from the latest stable GitHub release. Wulfwall verifies its size and SHA-256 digest before starting APT with the desktop's administrator prompt. Approve the prompt to install, and Wulfwall reopens the same workspace after APT succeeds. In-app installation requires a Debian-based system with APT, `pkexec` and a running graphical Polkit authentication agent. [GitHub Releases](https://github.com/Linux-Alex/wulfwall/releases)

## Agent

Open **Settings → Updates → SSH identities** to see routine management and agent update identities by firewall node and login. Local keys without a Wulfwall assignment are shown as **Unassigned**. Select a firewall node row and choose **Set administrator identity** to save an update identity for that node.

Select a server and choose **Update selected agent via SSH**. The identity selector offers saved administrator identities and unassigned local keys. Use **Add key file** for a key kept elsewhere, or select **Use default keys and SSH agent**. Wulfwall remembers the login and identity path for each node. The terminal handles SSH prompts such as a key passphrase, password or one-time code and asks for sudo when it runs the installer. The connection uses the node's pinned host key. After the terminal closes, Settings checks the installed agent versions again.

For manual transfer, **Save agent installer** generates a script from the running desktop build. Copy it to an already bootstrapped server and run `sudo sh wulfwall-agent-update.sh`. The update backs up the old helper files under `/var/lib/wulfwall/agent-updates` and replaces the helper scripts. It does not apply or reload firewall or proxy rules. Existing agent accounts, keys, access policies and Apache opt-in remain in place.
