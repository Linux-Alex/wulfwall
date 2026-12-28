# Reverse proxy workspace

Open **Reverse Proxies** and select a firewall node. **All proxies** shows the
discovered sites together. Choose a proxy instance to focus its inventory and
show its available actions.

## Connect and scan

Choose **Connect proxies…** and add a name, software type and configuration
path. **Browse…** reads directories on the selected node or inside the selected
container. Existing registrations remain available after updating Wulfwall.

For a Caddy instance in Docker, you can select the container and its
configuration path, such as `/etc/caddy/Caddyfile`. If you entered a host
path such as `/srv/proxy/Caddyfile`, Wulfwall can resolve a unique Caddy Docker
bind mount and display the effective container path. Choose the specific
container when several mount the file.

The scan adapts the Caddyfile using Caddy itself, combines routes for the same
host, and shows each hostname separately. A configuration that cannot be read
has a visible explanation in its row.
[Caddy command line](https://caddyserver.com/docs/command-line)

## Manage sites

- **Caddy site draft…** opens the selected instance's source. Double-clicking a
  discovered host selects its block when Wulfwall can locate it in that file.
  You can add, edit and remove explicit blocks or edit the full source. Imported
  site blocks are discovered by Caddy and edited in their own source files.
  **Check draft** adapts the candidate in Caddy's environment. **Export draft…**
  writes a private local file for review. The live configuration and its source
  file on the node are outside this workflow.
  [Caddyfile imports](https://caddyserver.com/docs/caddyfile/directives/import)
- Select the discovered system Apache instance for **Manage sites…** and
  **Modules…**. Existing enable, disable, edit and reload operations are available
  with the Apache agent helper. [Apache reverse proxies](APACHE_MANAGEMENT.md)

## Additional providers

The instance selector and site inventory can host dedicated providers for
Traefik and Nginx Proxy Manager. Each needs its own discovery and management
integration. Live Caddy management needs a separate apply workflow covering
candidate checks, source and running-config drift, backup, reload and rollback.
[Caddy API](https://caddyserver.com/docs/api)
