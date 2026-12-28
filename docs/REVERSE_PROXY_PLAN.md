# Apache and Caddy integration plan

Wulfwall discovers configured Apache and Caddy reverse proxies by node.


For system Apache site edits and module management, see [Apache reverse proxies](APACHE_MANAGEMENT.md).

## Using configured sources

Open **Reverse Proxies**, select the firewall node and choose **Proxy sources…**.
Add a descriptive instance name, choose Caddy or Apache and enter the absolute
configuration file path. **Browse…** lists directories on the selected node or
inside the selected Docker container. If the file is mounted into a container,
enter the path that Caddy sees inside that container. For example, a host file
at `/srv/proxy/Caddyfile` might be mounted as `/etc/caddy/Caddyfile` in the
container. Select the host path when Caddy is installed directly on the host.

Saving a source starts a read-only scan. The table shows aliases, listeners,
configuration paths and upstreams. Rows retain the source instance and route
paths in their details. Double-click to read a Caddy config or open the existing
managed Apache editor for an enabled system site. Wulfwall runs
`caddy adapt` in the selected environment to read file-backed routes.
[Caddy command line](https://caddyserver.com/docs/command-line)

**VPN → WireGuard containers…** uses the same node selector. Choose a discovered
container or enter its name. The scan reads interfaces, peers and handshake
status without saving private keys.

## Remaining work

- Inspect explicitly configured Caddy admin sockets for API-managed routes and
  distinguish running routes from the file-backed configuration.
- Add a preview, native validation, backup, reload and rollback workflow for
  Caddy changes.
- Resolve advanced Apache includes and templates. Apache operations and their
  requirements are covered in [Apache reverse proxies](APACHE_MANAGEMENT.md).
