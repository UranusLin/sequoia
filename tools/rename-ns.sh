#!/usr/bin/env bash
# Rename the placeholder namespace "slhgno" (gno.land/p/slhgno/..., gno.land/r/slhgno/...)
# everywhere, then regenerate the signed realm test fixtures, whose messages
# contain the realm paths. docs/e2e-gnodev.md is left alone: it records the
# output of a run under the old name. So is docs/message-format.md: its worked
# example is the hex of a fixture signed under the old name. The README's prose mentions of the old
# name are left too. The website (web/) is not rewritten: it takes the realm paths from VITE_REALM_*,
# which tools/dev-stack.sh writes from its NS (rewritten here); its unit tests pin data captured under
# the old name.
#
#   tools/rename-ns.sh <new-namespace>
#
# Then run the tests (see README.md). The namespace must be a valid path
# element for your deployer (on gno.land: your registered user name).
set -euo pipefail

NEW=${1:?usage: tools/rename-ns.sh <new-namespace>}
[[ $NEW =~ ^[a-z][a-z0-9_]*$ ]] || { echo "invalid namespace: $NEW" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

git grep -lz 'slhgno' -- '*.gno' '*.toml' '*.go' '*.sh' '*.md' ':!tools/rename-ns.sh' ':!docs/e2e-gnodev.md' ':!docs/message-format.md' |
	xargs -0 perl -pi -e "s{gno\.land/([pr])/slhgno/}{gno.land/\$1/$NEW/}g; s{(?<![\w.])([pr])/slhgno/}{\$1/$NEW/}g; s{\"slhgno\"}{\"$NEW\"}g; s{^NS=slhgno\$}{NS=$NEW}"

# RENAME_NS_NO_FIXTURES=1 skips the fixtures (tools/deploy.sh: it deploys without tests).
[ -n "${RENAME_NS_NO_FIXTURES:-}" ] || (cd tools/fixturegen && go run . -root ../.. -ns "$NEW")
echo "namespace is now $NEW"
