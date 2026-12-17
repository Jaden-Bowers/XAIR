#!/usr/bin/env bash
# Work on a private build copy only. RapidJSON 1.1.0 can do pointer
# arithmetic on the initial null stack before the first allocation.
set -euo pipefail
src=${1:-/usr/include}
dst=${2:?provide a new directory for the build headers}
mkdir -p "$dst"
if [[ -e "$dst/rapidjson" ]]; then echo 'choose an empty directory' >&2; exit 1; fi
cp -R "$src/rapidjson" "$dst/"
sed -i 's/stackTop_ + sizeof(T) \* count > stackEnd_/!stackTop_ || count > static_cast<size_t>(stackEnd_ - stackTop_) \/ sizeof(T)/; s/return static_cast<size_t>(stackTop_ - stack_);/return stack_ ? static_cast<size_t>(stackTop_ - stack_) : 0;/' "$dst/rapidjson/internal/stack.h"
