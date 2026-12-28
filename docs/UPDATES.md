# Update Wulfwall

Open **Settings → Updates** to see the running desktop version, the installed Debian package version and the version of each reachable server agent. Older agents installed before version reporting show **Legacy agent (version unavailable)**.

## Desktop

Choose **Check for desktop update** to check the latest stable GitHub release. When a newer package is available for your architecture, **Download and open installer** checks the package size and SHA-256 digest published by GitHub and hands the download to the desktop package installer. Restart Wulfwall once installation finishes. A source build can be newer than the latest published package even when they share the same version number. [GitHub Releases](https://github.com/Linux-Alex/wulfwall/releases)

## Agent

Select a server and choose **Update selected agent via SSH**. Enter the administrator login name. The terminal handles SSH prompts such as a password or one-time code and asks for sudo when it runs the installer. The connection uses the Wulfwall node's existing pinned host key. After the terminal closes, Settings checks the installed agent versions again.

For manual transfer, **Save agent installer** generates a script from the running desktop build. Copy it to an already bootstrapped server and run `sudo sh wulfwall-agent-update.sh`. The update backs up the old helper files under `/var/lib/wulfwall/agent-updates` and replaces the helper scripts. It does not apply or reload firewall or proxy rules. Existing agent accounts, keys, access policies and Apache opt-in remain in place.
