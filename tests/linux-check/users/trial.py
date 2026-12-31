"""Throwaway: the proposed fix for upgrades from 2.0.x and 2.1.0, whose volumes had fixed names."""
import sys
p = sys.argv[1]; s = open(p).read(); a = '  old_image="$(docker inspect'; assert s.count(a) == 1
s = s.replace(a, '''  # Up to 2.1.0 the volumes had fixed names. Without this the new version would start with empty ones.
  local name path var config
  config="$(docker compose config)"
  while read -r name path; do
    case "$path" in /var/lib/clickhouse) var=TUM_CH_DATA_VOLUME ;; /app/tum_logs) var=TUM_WORM_VOLUME ;; *) continue ;; esac
    grep -qE "^ +name: $name$" <<<"$config" && continue
    printf '\\n%s=%s\\n' "$var" "$name" >>.env
    export "$var=$name"
    echo "      Keeping your data volume $name ($var in .env)"
  done <<<"$volumes"
''' + a); open(p, "w").write(s); print("trial fix applied")
