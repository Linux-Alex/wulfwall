# Apache reverse proxies

Select the firewall node on **Reverse proxies** and choose **Scan selected node**. Wulfwall reads enabled Debian-style Apache site files, including entries linked from `sites-available`. It shows each virtual host on its own row with its listeners, aliases, full configuration path and discovered upstreams. HTTP and HTTPS vhosts for the same name are separate when they have separate Apache blocks. Scan again to replace an older snapshot that shows a single summary row. [Apache virtual hosts](https://httpd.apache.org/docs/2.4/vhosts/)

Double-click an Apache row to read its source and edit literal `ProxyPass` and `ProxyPassReverse` upstream URLs from that virtual host. The editor supports HTTP, HTTPS, WS and WSS targets. Advanced directives, rewrite rules and the rest of the site file stay visible in the source preview. Choose **Push and apply** to send the edited upstreams to the selected node. The helper checks whether the file changed since it was opened, backs it up under `/var/lib/wulfwall/apache-history`, validates the new configuration and reloads Apache. If validation or reload fails, the helper restores the original file and attempts to reload it. After a successful apply, Wulfwall scans the node again. [Apache reverse proxy directives](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html)

Select the system Apache instance on **Reverse Proxies**, then choose **Modules…** to see available and enabled Debian Apache modules. Select an available module and confirm **Enable and reload**. Wulfwall uses Apache's packaged module activation, validates the configuration, and restores the previous module links if activation fails.

## Add, enable or disable a site

Choose **Manage sites…** for the system Apache instance and select an instance by name and configuration directory. **Add configuration** creates a named HTTP virtual host with a hostname and an HTTP or HTTPS upstream. The file is created in `sites-available`. You can enable it immediately or later. **Disable** removes the enabled link and keeps the available file. If activation fails, the helper restores the previous link and keeps the new configuration available for review. [Debian Apache site layout](https://manpages.debian.org/bookworm/apache2/a2ensite.8.en.html)

The host Apache instance is detected automatically. For a separate Debian-style Apache in Docker, the node administrator can register a container and its own bind-mounted configuration directory in the root-owned `/etc/wulfwall-apache-instances.json`:

```json
[{"id":"apache-team","container":"apache-team","root":"/srv/apache-team/config"}]
```

In this example Docker must bind that exact host directory to `/etc/apache2` in the named container. The host path and its parent directories must be root-owned and protected from non-root writes. The helper verifies the mount and runs the container's own `apache2ctl` when changing which sites are enabled. The main discovery table continues to show host virtual hosts.

## Enable management on an existing agent

Read-only discovery works through an existing agent. Site updates and module activation require the current agent helper, Python 3 and the Debian Apache service tools on the node. For an existing installation, use **Settings → Updates** to update the selected agent over SSH or save a standalone administrator installer.

A node administrator must also opt in to Apache writes by placing an empty root-owned, non-writable-by-others file at `/etc/wulfwall-apache-management`. For example, on the node:

```sh
sudo install -o root -g root -m 0644 /dev/null /etc/wulfwall-apache-management
```

The opt-in enables the fixed site edit and module activation operations. The helper checks the enabled site's real path and accepts URL changes to supported directive lines. Site files with complex routing, including nested includes, balancers, templated directives and `RewriteRule` proxying, may need manual review. Caddy continues to use the existing read-only host configuration summary.
