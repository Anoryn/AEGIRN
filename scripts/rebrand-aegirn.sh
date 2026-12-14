#!/usr/bin/env bash
# AEGIRN 品牌批量替换脚本（幂等，可重复运行）。
# 用法： bash scripts/rebrand-aegirn.sh [项目根目录，默认脚本所在仓库根]
#
# 保护 suspend / suspected / Suspense 等 susp 词族；
# 不修改数据库名 usp（连接串的值由环境变量提供，不在源码中）。
# 跳过 target / node_modules / dist / var / .git / .workbuddy 目录。
# dist 请用 npm run build 重新生成。

set -euo pipefail

ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

# 暂存 susp 的三种大小写形式，避免误改成 aegirn。
PROTECT_LOW='@@KEEPLOW@@'
PROTECT_UP='@@KEEPUP@@'
PROTECT_TITLE='@@KEEPTITLE@@'
RESTORE_LOW='@@RESTORELOW@@'
RESTORE_UP='@@RESTOREUP@@'
RESTORE_TITLE='@@RESTORE_TITLE@@'

replace_one() {
  local f="$1"
  LC_ALL=C sed -i \
    -e "s/SUSP/$RESTORE_UP/g" \
    -e "s/Susp/$RESTORE_TITLE/g" \
    -e "s/susp/$RESTORE_LOW/g" \
    -e 's/Unified Security Platform/AEGIRN Security/g' \
    -e 's/USP/AEGIRN/g' \
    -e 's/Usp/Aegirn/g' \
    -e 's/usp/aegirn/g' \
    -e "s/$RESTORE_UP/SUSP/g" \
    -e "s/$RESTORE_TITLE/Susp/g" \
    -e "s/$RESTORE_LOW/susp/g" \
    "$f"
}

mapfile -d '' FILES < <(
  find "$ROOT/backend" "$ROOT/frontend/src" "$ROOT/docs" "$ROOT/scripts" "$ROOT/src-tauri" \
    -type d \( -name target -o -name node_modules -o -name .git -o -name .workbuddy -o -name dist -o -name var \) -prune -o \
    -type f -print0
  for rel in frontend/package.json frontend/package-lock.json frontend/index.html \
             frontend/vite.config.ts frontend/vitest.unit.config.ts frontend/tsconfig.json; do
    [ -f "$ROOT/$rel" ] && printf '%s\0' "$ROOT/$rel"
  done
)

count=0
for f in "${FILES[@]}"; do
  case "$(basename "$f")" in
    rebrand-aegirn.ps1|rebrand-aegirn.sh) continue ;;
  esac
  # 跳过二进制文件（NUL 字节），并跳过没有真实品牌字符串的文件，
  # 避免 sed 对无关文件造成换行符变动。
  if LC_ALL=C grep -qI '' "$f" 2>/dev/null &&
     LC_ALL=C grep -qP '(?<!S)USP|Usp|Unified Security Platform|(?<![sS])usp' "$f" 2>/dev/null; then
    before="$(cksum < "$f")"
    replace_one "$f"
    after="$(cksum < "$f")"
    if [ "$before" != "$after" ]; then
      echo "UPDATED  $f"
      count=$((count + 1))
    fi
  fi
done

# Tauri 标识符精确设置。
if [ -f "$ROOT/src-tauri/tauri.conf.json" ]; then
  LC_ALL=C sed -i -E 's/"identifier"[[:space:]]*:[[:space:]]*"[^"]+"/"identifier": "com.aegirn.desktop"/' \
    "$ROOT/src-tauri/tauri.conf.json"
fi

echo "DONE. files changed: $count"
echo "Next: run 'npm run build' in frontend/."
