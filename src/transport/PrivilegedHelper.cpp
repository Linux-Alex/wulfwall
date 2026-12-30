// SPDX-License-Identifier: MIT
#include "transport/PrivilegedHelper.h"

#include "SignedAgentFiles.h"

namespace ww::transport::privileged {

QString signedUpdateEnrollment(const QString &shellAgent)
{
    return QStringLiteral(R"SH(
wulfwall_enroll_signed_updates() (
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    if ! grep -Fxq -- "$1 ALL=(root) NOPASSWD: /usr/local/lib/wulfwall/ctl" \
        /etc/sudoers.d/wulfwall-agent; then
        echo 'Signed updates need an account provisioned by Wulfwall.' >&2
        exit 1
    fi
    umask 077
    setup_dir=$(mktemp -d /tmp/wulfwall-signing.XXXXXXXX) || exit 1
    trap 'rm -rf -- "$setup_dir"' EXIT
    cat > "$setup_dir/enable-signed-agent-updates.sh" <<'WW_SIGNED_SETUP' || exit 1
%1
WW_SIGNED_SETUP
    cat > "$setup_dir/wulfwall-agent-updater.sh" <<'WW_SIGNED_UPDATER' || exit 1
%2
WW_SIGNED_UPDATER
    cat > "$setup_dir/wulfwall-agent-release.pub" <<'WW_SIGNED_KEY' || exit 1
%3
WW_SIGNED_KEY
    sh "$setup_dir/enable-signed-agent-updates.sh" --if-unconfigured \
        "$setup_dir/wulfwall-agent-release.pub" "$1"
)
wulfwall_enroll_signed_updates %4 ||
    echo 'Could not enable signed updates. See the One-click setup guide for details.' >&2
)SH").arg(QString::fromUtf8(signedUpdateSetup).trimmed(), QString::fromUtf8(signedUpdateRunner).trimmed(),
          QString::fromUtf8(signedUpdatePublicKey).trimmed(), shellAgent);
}

}
