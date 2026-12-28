// Wulfwall — scoped Apache operations for an opted-in Debian-style node.
// SPDX-License-Identifier: MIT
#pragma once

#include <QString>

namespace ww::transport::privileged {

inline QString apacheHelperPath() { return QStringLiteral("/usr/local/lib/wulfwall/apache-manage"); }

inline QString apacheHelperScript()
{
    return QStringLiteral(R"PY(#!/usr/bin/python3 -I
"""Apply literal reverse-proxy edits and enable supported Apache modules."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path("/etc/apache2")
OPT_IN = Path("/etc/wulfwall-apache-management")
INSTANCES = Path("/etc/wulfwall-apache-instances.json")
STATE = Path("/var/lib/wulfwall/apache-history")
APACHECTL = "/usr/sbin/apache2ctl"
SYSTEMCTL = "/usr/bin/systemctl"
A2ENMOD = "/usr/sbin/a2enmod"
DOCKER = "/usr/bin/docker"
LIMIT = 256 * 1024
MODULES = ("proxy", "proxy_http", "proxy_wstunnel", "proxy_balancer",
           "lbmethod_byrequests", "ssl", "headers", "rewrite", "http2")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
SITE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.conf\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
TARGET = re.compile(
    rb"(?:https?|wss?)://(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])"
    rb"(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%/+=,;:@-]*)?\Z"
)
DIRECTIVE = re.compile(rb"^[ \t]*ProxyPass(?:Reverse)?[ \t]+", re.I)
TOKEN = re.compile(rb'"[^"\r\n]*"|\x27[^\x27\r\n]*\x27|[^ \t\r\n"\x27]+')


def command(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=25, env=ENV, check=False)
    if result.returncode:
        # Keep server-side diagnostics local. They can contain source data.
        raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed (exit {result.returncode})")
    return result.stdout


def root_owned(path):
    info = path.stat(follow_symlinks=False)
    if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
        raise ValueError(f"{path} must be root-owned and protected")
    return info


def instances():
    inventory = {}
    if ROOT.is_dir():
        inventory["host"] = {"name": "Apache on host", "root": ROOT}
    if INSTANCES.exists():
        if root_owned(INSTANCES).st_size > LIMIT:
            raise ValueError("Apache instance registry is too large")
        for item in json.loads(INSTANCES.read_bytes()):
            key, container = item["id"], item["container"]
            root = Path(item["root"])
            if (not IDENTIFIER.fullmatch(key) or not IDENTIFIER.fullmatch(container)
                    or key == "host" or key in inventory or not root.is_absolute()
                    or root == ROOT or root.resolve() != root):
                raise ValueError("Invalid or duplicate Apache instance registration")
            for folder in (root, *root.parents):
                root_owned(folder)
            inventory[key] = {"name": f"Apache in {container}", "root": root,
                              "container": container}
    return inventory


def managed_directories(entry):
    root = entry["root"]
    available, enabled = root / "sites-available", root / "sites-enabled"
    for folder in (root, available, enabled):
        root_owned(folder)
    if entry.get("container"):
        mounts = json.loads(command(DOCKER, "inspect", "--type", "container", "--format",
                                    "{{json .Mounts}}", entry["container"]))
        if not any(mount.get("Type") == "bind" and mount.get("Source") == str(root)
                   and mount.get("Destination") == "/etc/apache2" for mount in mounts):
            raise ValueError("The registered Apache root is not mounted at /etc/apache2 in the container")
    return available, enabled


def list_sites():
    result = []
    for key, entry in instances().items():
        paths = {"id": key, "name": entry["name"], "root": str(entry["root"])}
        try:
            available, enabled = managed_directories(entry)
            files = sorted({file.name for folder in (available, enabled) for file in folder.iterdir()
                            if SITE.fullmatch(file.name) and file.is_file()})[:256]
            paths["sites"] = [
                {"name": name, "available": (available / name).is_file(),
                 "enabled": (enabled / name).is_file(),
                 "path": str((available if (available / name).is_file() else enabled) / name)}
                for name in files
            ]
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            paths["error"] = str(error)
        result.append(paths)
    return {"instances": result}


def check_instance(entry):
    if entry.get("container"):
        command(DOCKER, "exec", entry["container"], APACHECTL, "configtest")
    else:
        command(SYSTEMCTL, "is-active", "--quiet", "apache2")
        command(APACHECTL, "configtest")


def reload_instance(entry):
    check_instance(entry)
    if entry.get("container"):
        command(DOCKER, "exec", entry["container"], APACHECTL, "graceful")
        running = command(DOCKER, "inspect", "--type", "container", "--format",
                          "{{.State.Running}}", entry["container"])
        if running.strip() != b"true":
            raise RuntimeError("Apache container stopped during reload")
    else:
        command(SYSTEMCTL, "reload", "apache2")
        command(SYSTEMCTL, "is-active", "--quiet", "apache2")


def set_site_state(entry, available, link, enabled):
    relative = f"../sites-available/{available.name}"
    if link.is_symlink() and link.resolve(strict=True) == available:
        original_target = os.readlink(link)
    elif os.path.lexists(link):
        raise ValueError("An existing enabled entry points to a different configuration")
    else:
        original_target = None
    if bool(original_target) == enabled:
        return
    check_instance(entry)
    if enabled:
        link.symlink_to(relative)
    else:
        link.unlink()
    try:
        reload_instance(entry)
    except Exception as failure:
        if enabled and link.is_symlink() and os.readlink(link) == relative:
            link.unlink()
        elif not enabled and not os.path.lexists(link):
            link.symlink_to(original_target)
        else:
            raise RuntimeError(f"{failure}. Site link changed concurrently; inspect {link}.") from failure
        try:
            reload_instance(entry)
        except Exception as restore:
            raise RuntimeError(f"{failure}. Site link restored, reload failed.") from restore
        raise RuntimeError(f"{failure}. Previous site state restored.") from failure


def manage_site(request):
    entry = instances()[request["instance"]]
    available, enabled = managed_directories(entry)
    name = request["site"]
    if not isinstance(name, str) or not SITE.fullmatch(name):
        raise ValueError("Use a site filename such as example.conf")
    destination, link = available / name, enabled / name
    changes_state = request["enabled"]
    if type(changes_state) is not bool:
        raise ValueError("Choose whether the site is enabled")
    if request["action"] == "site-state":
        if not stat.S_ISREG(root_owned(destination).st_mode):
            raise ValueError("The available site must be a regular file")
        set_site_state(entry, destination, link, changes_state)
        return {"path": str(destination)}

    host = request["hostname"]
    upstream = request["upstream"]
    if not HOSTNAME.fullmatch(host) or not TARGET.fullmatch(upstream.encode("ascii")):
        raise ValueError("Enter a hostname and a literal upstream URL")
    # This starter runs on HTTP. Existing TLS vhosts keep their own configuration.
    if not upstream.startswith(("http://", "https://")):
        raise ValueError("Use an HTTP or HTTPS upstream for a new site")
    engine = "    SSLProxyEngine On\n" if upstream.startswith("https://") else ""
    source = (f"<VirtualHost *:80>\n    ServerName {host}\n    ProxyRequests Off\n"
              f'{engine}    ProxyPass "/" "{upstream}"\n'
              f'    ProxyPassReverse "/" "{upstream}"\n</VirtualHost>\n')
    if os.path.lexists(link):
        raise ValueError("A site with that name already exists in sites-enabled")
    fd, temp = tempfile.mkstemp(prefix=".wulfwall-new-", dir=available)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(source)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        os.link(temp, destination, follow_symlinks=False)
    finally:
        Path(temp).unlink(missing_ok=True)
    if changes_state:
        # A failed enable leaves the new file available so the operator can diagnose it.
        try:
            set_site_state(entry, destination, link, True)
        except Exception as error:
            raise RuntimeError(f"{error}. The new site file is available at {destination}.") from error
    return {"path": str(destination)}


def site_path(name):
    if not isinstance(name, str) or not SITE.fullmatch(name):
        raise ValueError("Select an enabled .conf site")
    for folder in (ROOT, ROOT / "sites-enabled", ROOT / "sites-available"):
        root_owned(folder)
    enabled = ROOT / "sites-enabled" / name
    resolved = enabled.resolve(strict=True)
    if resolved.parent not in (ROOT / "sites-available", ROOT / "sites-enabled"):
        raise ValueError("The site resolves outside Apache's site directories")
    info = root_owned(resolved)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > LIMIT:
        raise ValueError("The site must be a regular configuration file under 256 KiB")
    return resolved


def patch_text(source, edits):
    if not isinstance(edits, list) or not 1 <= len(edits) <= 128:
        raise ValueError("Select one or more proxy upstream changes")
    if b"\x00" in source:
        raise ValueError("The configuration is not a text file")
    lines = source.splitlines(keepends=True)
    seen = set()
    for edit in edits:
        index = edit["line"]
        if type(index) is not int or not 1 <= index <= len(lines) or index in seen:
            raise ValueError("Invalid or repeated directive line")
        seen.add(index)
        old = edit["old"].encode("ascii")
        new = edit["new"].encode("ascii")
        if len(new) > 2048 or not TARGET.fullmatch(old) or not TARGET.fullmatch(new):
            raise ValueError("Use a literal HTTP, HTTPS, WS or WSS upstream URL")
        line = lines[index - 1]
        directive = DIRECTIVE.match(line)
        if not directive or line.rstrip().endswith(b"\\") or (
                index > 1 and lines[index - 2].rstrip().endswith(b"\\")):
            raise ValueError("Select a single-line ProxyPass or ProxyPassReverse directive")
        tokens = list(TOKEN.finditer(line, directive.end()))
        if not tokens:
            raise ValueError("No upstream on the selected line")
        # A local path precedes the target outside Location blocks.
        target_index = int(tokens[0].group().strip(b"\"'").startswith(b"/"))
        if target_index >= len(tokens):
            raise ValueError("No upstream on the selected line")
        token = tokens[target_index]
        start, end = token.span()
        if token.group().startswith((b'"', b"'")):
            start += 1
            end -= 1
        if line[start:end] != old:
            raise ValueError("The upstream no longer matches the original value")
        lines[index - 1] = line[:start] + new + line[end:]
    return b"".join(lines)


def atomic_write(path, data):
    info = path.stat(follow_symlinks=False)
    fd, temp = tempfile.mkstemp(prefix=".wulfwall-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(), info.st_uid, info.st_gid)
            shutil.copystat(path, temp, follow_symlinks=False)
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def reload_apache():
    command(APACHECTL, "configtest")
    command(SYSTEMCTL, "reload", "apache2")
    command(SYSTEMCTL, "is-active", "--quiet", "apache2")


def apply_site(request):
    name = request["site"]
    path = site_path(name)
    previous = path.read_bytes()
    if hashlib.sha256(previous).hexdigest() != request["digest"]:
        raise ValueError("The site changed on the node. Reopen the editor before applying.")
    updated = patch_text(previous, request["edits"])
    command(APACHECTL, "configtest")
    command(SYSTEMCTL, "is-active", "--quiet", "apache2")
    backup = Path(tempfile.mkdtemp(prefix="site-", dir=STATE)) / path.name
    with backup.open("xb") as stream:
        stream.write(previous)
        stream.flush()
        os.fsync(stream.fileno())
    if site_path(name) != path or path.read_bytes() != previous:
        raise ValueError("The site changed on the node. Reopen the editor before applying.")
    try:
        atomic_write(path, updated)
        reload_apache()
    except Exception as failure:
        if path.read_bytes() != updated:
            raise RuntimeError(f"{failure}. Inspect the live file. Backup: {backup}") from failure
        atomic_write(path, previous)
        try:
            reload_apache()
        except Exception as restore:
            raise RuntimeError(f"{failure}. File restored, reload failed. Backup: {backup}") from restore
        raise RuntimeError(f"{failure}. Previous configuration restored. Backup: {backup}") from failure
    return {"backup": str(backup)}


def module_status():
    return {"modules": [
        {"name": name, "available": (ROOT / "mods-available" / f"{name}.load").is_file(),
         "enabled": (ROOT / "mods-enabled" / f"{name}.load").is_file()}
        for name in MODULES
    ]}


def enable_modules(request):
    names = request["modules"]
    if not isinstance(names, list) or not names or any(name not in MODULES for name in names):
        raise ValueError("Select modules from the supported list")
    available = ROOT / "mods-available"
    enabled = ROOT / "mods-enabled"
    for folder in (ROOT, available, enabled):
        root_owned(folder)
    for name in names:
        root_owned(available / f"{name}.load")
    command(APACHECTL, "configtest")
    command(SYSTEMCTL, "is-active", "--quiet", "apache2")
    before = {entry.name for entry in enabled.iterdir()}
    try:
        command(A2ENMOD, *dict.fromkeys(names))
        reload_apache()
    except Exception as failure:
        for entry in enabled.iterdir():
            if entry.name not in before and entry.is_symlink() and entry.resolve().parent == available:
                entry.unlink()
        try:
            reload_apache()
        except Exception as restore:
            raise RuntimeError(f"{failure}. Module links restored, reload failed.") from restore
        raise RuntimeError(f"{failure}. Previous modules restored.") from failure
    return module_status()


def main():
    if len(sys.argv) != 1:
        raise ValueError("Unexpected arguments")
    payload = sys.stdin.buffer.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("Request exceeds 256 KiB")
    request = json.loads(payload)
    action = request["action"]
    if action == "modules":
        return module_status()
    if action == "sites":
        return list_sites()
    if not OPT_IN.is_file():
        raise ValueError(f"Apache writes require a root-owned {OPT_IN} on the node")
    root_owned(OPT_IN)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    root_owned(STATE)
    with (STATE / "apply.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "apply-site":
            return apply_site(request)
        if action == "enable-modules":
            return enable_modules(request)
        if action in ("create-site", "site-state"):
            return manage_site(request)
        raise ValueError("Unknown Apache action")


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
)PY");
}

} // namespace ww::transport::privileged
