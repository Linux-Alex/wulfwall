# Update Wulfwall

Open **Settings → Updates** to see the running desktop version, the installed Debian package version and the version of each reachable server agent. Older agents installed before version reporting show **Legacy agent (version unavailable)**.

## Desktop

**Check for desktop updates at startup** is enabled by default. When an update is available, the status bar button opens **Settings → Updates**. You can turn startup checks off there and use **Check for desktop update** at any time.

Choose **Install update and restart** to download the matching package from the latest stable GitHub release. Wulfwall verifies its size and SHA-256 digest before starting APT with the desktop's administrator prompt. Approve the prompt to install, and Wulfwall reopens the same workspace after APT succeeds. In-app installation requires a Debian-based system with APT, `pkexec` and a running graphical Polkit authentication agent. [GitHub Releases](https://github.com/Linux-Alex/wulfwall/releases)

## Agent

Choose a node and click **Update agent**. After one-time setup on that node, Wulfwall downloads the publisher's signed update and uses the existing agent SSH connection to install it. The server verifies the release signature and rejects downgrades. Regular updates need no administrator login, MFA prompt, or file transfer by the operator.

Starting with 0.2.3, the administrator installs the bundled signer and signed updater as part of normal agent onboarding. For an existing node that still needs setup, update the desktop to 0.2.3 or newer, select the node under **Settings → Updates**, and choose **Agent options → Update through administrator SSH** once. The existing authorization prompts also cover enrolling the bundled signer. Wulfwall preserves a previously configured signer.

The latest GitHub release must contain a signed agent bundle for the update button to install it. **Agent options** also contains **Install a signed bundle from file**. [One-click setup guide](https://wulfwall.marinic.eu/docs/updates/#agent)

### Manual setup

For older desktop versions or a custom signer, download the `wulfwall-agent-signed-setup-<version>.tar.gz` archive from [GitHub Releases](https://github.com/Linux-Alex/wulfwall/releases), verify it against the release checksum, then copy and extract it on the node. The same three files are in `/usr/share/wulfwall/agent-updates/` in the Debian package.

From the extracted directory, run the following in your administrator SSH session.

```bash
ssh-keygen -lf wulfwall-agent-release.pub
sudo sh enable-signed-agent-updates.sh wulfwall-agent-release.pub
```

Before granting trust, compare the fingerprint with the one in the release notes or with the [public key in the tagged source](https://github.com/Linux-Alex/wulfwall/blob/v0.2.2/packaging/wulfwall-agent-release.pub). If the node uses a custom unprivileged agent login, pass it after the key filename. Then select the node and click **Update agent**. If the agent is already at the latest version, this setup enables the button for future releases.

### Build a signed bundle

Use the CLI from the build you want to test or release. The target agent needs an older reported version. Use a disposable signing key and a test node for trial runs.

```bash
ssh-keygen -t ed25519 -f release-signing
wulfwall agent-update-installer > wulfwall-agent-update.sh
scripts/sign-agent-update.sh release-signing wulfwall-agent-update.sh
```

Use `release-signing.pub` in the one-time setup. Select the resulting `wulfwall-agent-v<version>.signed` in the update menu. For one-click downloads, publish that file with the matching stable GitHub release. The release signature uses OpenSSH's file-signing tools. [OpenSSH signing and verification](https://man.openbsd.org/ssh-keygen#-Y)

### Administrator SSH and manual installation

Open **Settings → Updates → Agent options → SSH identities** to see routine management and agent update identities by firewall node and login. Local keys without a Wulfwall assignment are shown as **Unassigned**. Select a firewall node row and choose **Set administrator identity** to save an update identity for that node.

Choose **Agent options → Update through administrator SSH**. The identity selector offers saved administrator identities and unassigned local keys. Use **Add key file** for a key kept elsewhere, or select **Use default keys and SSH agent**. Wulfwall remembers the login and identity path for each node. The terminal handles SSH prompts such as a key passphrase, password or one-time code and asks for sudo when it runs the installer. The connection uses the node's pinned host key. After the terminal closes, Settings checks the installed agent versions again.

To repair a bootstrapped agent, open **Settings → Updates**, select the server under **Server agents**, and choose **Reinstall agent**. Confirm the bundled version and open the administrator SSH session. Reinstall backs up existing helpers and replaces them, even if a helper is missing. The existing account, SSH key, host pin, firewall rules and proxy settings stay in place.

For manual transfer, **Save agent installer** generates a script from the running desktop build. Copy it to an already bootstrapped server and run `sudo sh wulfwall-agent-update.sh`. For a script that also enables signed updates, run `wulfwall agent-update-installer wulfwall-agent > wulfwall-agent-update.sh` on your workstation, substituting the provisioned username if it differs. Agent updates back up the old helper files under `/var/lib/wulfwall-agent-updates` before replacing them. The firewall and proxy configuration stay active during installation.

## Geographic IP ranges

Open **Network objects → Countries and continents** or double-click the **Geography** category. Use the **Countries** or **Continents** selector and search by name or code. Select a row to see its IPv4 and IPv6 counts and prefixes. Use the family selector to narrow the list. Select one or more rows and choose **Add to workspace** to create shared objects for **Source** or **Destination** in nftables access policies.

The **Workspace** column shows which regions are saved. **Saved only** filters to those rows, and the details show their object names and scopes. Saved objects are available for draft rules. A row marked **Saved · refresh needed** uses a different snapshot from the downloaded list.

For a continent, choose **Countries and territories** to see its members and their prefix counts. The Europe entry represents the continent and includes Slovenia. Its preview combines the members' prefixes in country-code order. Use the **All members** selector above the preview to see one country's ranges. Adding Europe saves the full continent, regardless of the preview filter.

Under **Countries**, **Europe-wide registry allocations (EU)** is the separate IPdeny entry for prefixes recorded under the `EU` registry code. For national ranges such as Slovenia's, use **Countries → Slovenia** or **Continents → Europe**. New continent objects are saved with **(continent)** in their name.

**Check for updates** compares your download with both IPdeny archives and shows when the data was downloaded and checked. Use **Refresh ranges** or **Settings → Updates → Refresh geographic IP ranges** to download the dataset and update the saved objects. A failed download keeps the previous snapshot. If ranges used by a captured revision change, capture and review a new revision before deployment. IPdeny uses regional registry records, so a registered country can differ from where an address is used. Continent membership comes from Unicode CLDR territory containment. [IPdeny data downloads](https://www.ipdeny.com/downloads/) · [Unicode CLDR](https://github.com/unicode-org/cldr-json/blob/main/cldr-json/cldr-core/supplemental/territoryContainment.json)
