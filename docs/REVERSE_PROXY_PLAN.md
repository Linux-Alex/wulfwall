# Apache and Caddy integration plan

Apache site discovery and scoped upstream and module management are now available. See [Apache reverse proxies](APACHE_MANAGEMENT.md) for the implemented workflow and its requirements. This plan records the original baseline and the remaining work for structured Caddy and advanced Apache discovery.

## What Wulfwall already does

- Discovery can connect to a registered local or SSH node. Apache discovery reads files in `/etc/apache2/sites-enabled`. Caddy discovery looks for a host-side `/etc/caddy/Caddyfile`. Both use line matching.
- Discovery snapshots already store proxy summaries. The desktop Reverse proxies page displays the software, configuration path, host names and backends. Selecting a firewall node uses that node's stored discovery result.
- Collection is incomplete. Apache currently merges what it finds into one row, skips configured aliases and may collect a URL path in place of its upstream. Caddy has no structured route parsing, instance detection or container-aware collection. In a recorded comparison, Apache's native vhost listing showed more configured names and aliases than Wulfwall reported. The same host had a Caddy container visible in Docker discovery without a Caddy configuration in its proxy snapshot.

## 1. Read Apache and show its virtual hosts

Use the selected node's existing discovery connection. Run the fixed read-only vhost listing command `apache2ctl -S` or the supported equivalent. Use the result for address and port groups, effective default vhosts, names, aliases and source file locations. Read only the permitted configuration sources for those vhosts to locate `ProxyPass`, `ProxyPassMatch`, location-scoped rules and TLS settings. Treat includes, balancers, dynamic substitutions and rewrite-based proxying as partial evidence whenever they cannot be resolved reliably. Apache's dump reports how it parses the current files, so label these results as configured. Use listener observations separately. [Apache virtual hosts](https://httpd.apache.org/docs/current/vhosts/) · [Apache mod_proxy](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html)

Start with sanitised fixtures representative of your host installation. Compare the first approved read against the existing native listing, including both HTTP and HTTPS and wildcard aliases.

## 2. Read host and container Caddy

Detect Caddy instances independently of the default configuration path. For a known file-backed instance, run a fixed `caddy adapt` read against the identified file and parse the resulting JSON, including nested routes and upstream groups. For running instances that already expose an approved local admin socket or loopback endpoint, consider a separate fixed `GET` of the HTTP configuration subtree. Do not change the endpoint's binding or use the API to write. Label API results as running and file adaptations as configured. [Caddy command line](https://caddyserver.com/docs/command-line) · [Caddy API](https://caddyserver.com/docs/api)

Reuse Docker discovery for the container identity. Use narrowly scoped metadata queries and a fixed collector in the selected container where needed. A container with inaccessible configuration stays visible with a readable status. Cover a host Caddyfile, a mounted container Caddyfile with imports, and an admin endpoint with access disabled. [Caddyfile import](https://caddyserver.com/docs/caddyfile/directives/import)

## 3. Display and verify the inventory

- Group the view by firewall node and proxy instance. Show one row per site or route with host names, aliases, listener, TLS, match path, upstream and source. Expand a row to show all upstreams and any partial-parsing or access warnings.
- Include timestamps and collection status. Distinguish stale snapshots, configured routes, runtime API results and observed sockets. Link an upstream to a discovered container only when its address, port and network match.
- Extend the existing snapshot format additively so old database snapshots remain readable. Collect and persist normalized fields. Redact credentials, tokens and sensitive headers before storing or displaying anything. Apply output limits and keep parser fixtures free of live secrets.
- Test host and container discovery against disposable Apache and Caddy fixtures. Acceptance for the first read-only milestone includes correct per-node selection, parity with native vhost and route listings for supported cases, and clear messages for unreadable or unsupported configurations. Fixture checks must verify that the collector leaves the files and active configuration intact.

## Later milestone after review

Plan an explicit managed set of vhosts or routes per proxy. Start with preview, diff and local revision history. Only add writes once there is a tested backup, drift check, native validation, reload, health check and rollback for each proxy. Apache should start with dedicated managed include files so unrelated configuration stays outside the write path. Caddy should respect whether files or the API own the configuration and use conditional API updates where applicable. [Apache program options](https://httpd.apache.org/docs/2.4/programs/httpd.html) · [Caddy API](https://caddyserver.com/docs/api)

The next implementation step, after approval, is the Apache read-only collector and its fixtures. Host and container Caddy follow the same normalized snapshot and display model.
