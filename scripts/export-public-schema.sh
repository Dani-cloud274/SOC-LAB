#!/usr/bin/env bash
# Exportación de estructura para documentación; no se importa ni modifica la BD.
set -euo pipefail
umask 077
SOC_SCHEMA_DIR="$HOME/soc-lab/automation/publication-export"
mkdir -p -- "$SOC_SCHEMA_DIR"
SOC_SCHEMA_TEMP=$(mktemp "$SOC_SCHEMA_DIR/.schema-public.XXXXXX.sql")
trap 'rm -f -- "$SOC_SCHEMA_TEMP"' EXIT
sudo timeout 30s docker exec soc-automation-mariadb-1 sh -c 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb-dump --user=root --no-data --skip-triggers --skip-comments --skip-add-drop-table --skip-lock-tables --no-tablespaces soc_lab incidents incident_decisions incident_timeline response_executions' > "$SOC_SCHEMA_TEMP"
python3 - "$SOC_SCHEMA_TEMP" <<'PY'
import re,sys
from pathlib import Path
text=Path(sys.argv[1]).read_text()
expected={'incidents','incident_decisions','incident_timeline','response_executions'}
names=set(re.findall(r'CREATE TABLE\s+`([^`]+)`',text,re.I))
if names!=expected:
    raise SystemExit('La salida no contiene exactamente las cuatro tablas esperadas; no se conserva.')
if re.search(r'^\s*(INSERT\s+INTO|REPLACE\s+INTO|CREATE\s+USER|ALTER\s+USER|GRANT\s)',text,re.I|re.M):
    raise SystemExit('La salida incluye instrucciones ajenas a una exportacion de estructura; no se conserva.')
PY
SOC_SCHEMA_FILE="$SOC_SCHEMA_DIR/schema-public-$(date -u +%Y%m%dT%H%M%SZ).sql"
if [ -e "$SOC_SCHEMA_FILE" ]; then
    printf 'El archivo destino ya existe; no se sobrescribe.\n' >&2
    exit 1
fi
mv -- "$SOC_SCHEMA_TEMP" "$SOC_SCHEMA_FILE"
trap - EXIT
printf 'Estructura exportada, sin filas ni usuarios SQL: %s\n' "$SOC_SCHEMA_FILE"
