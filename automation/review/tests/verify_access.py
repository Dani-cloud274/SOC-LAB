"""Run against the real VM during installation. No incident is modified."""
from pathlib import Path
import pymysql


def main():
    connection = pymysql.connect(
        host="mariadb", user="soc_review", database="soc_lab",
        password=Path("/run/secrets/db_password").read_text().strip(),
        connect_timeout=3, read_timeout=5, write_timeout=5,
        charset="utf8mb4", autocommit=False,
        init_command="SET time_zone = '+00:00'",
    )
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id, event_id, status FROM incidents ORDER BY id LIMIT 1")
            cursor.fetchall()
            cursor.execute("UPDATE incidents SET status = %s WHERE id = 0 AND status = 'pending'", ("pending",))
            connection.rollback()
            for statement in (
                "UPDATE incidents SET agent_ip = agent_ip WHERE id = 0",
                "UPDATE incident_decisions SET consumed_at = NULL WHERE id = 0",
                "DELETE FROM incident_decisions WHERE id = 0",
                "DELETE FROM incident_timeline WHERE id = 0",
            ):
                try:
                    cursor.execute(statement)
                except pymysql.err.OperationalError as error:
                    if error.args[0] not in (1142, 1143):
                        raise
                else:
                    raise RuntimeError("Permisos excesivos en el usuario del panel")
                finally:
                    connection.rollback()
            cursor.execute("SELECT TABLE_NAME, PRIVILEGE_TYPE FROM information_schema.TABLE_PRIVILEGES WHERE TABLE_SCHEMA = %s AND GRANTEE = %s", ("soc_lab", "'soc_review'@'%'"))
            expected = {
                ("incidents", "SELECT"), ("incident_decisions", "SELECT"),
                ("incident_decisions", "INSERT"), ("incident_timeline", "SELECT"),
                ("incident_timeline", "INSERT"),
            }
            if set(cursor.fetchall()) != expected:
                raise RuntimeError("Los permisos de tabla no coinciden con la politica")
            cursor.execute("SELECT TABLE_NAME, COLUMN_NAME, PRIVILEGE_TYPE FROM information_schema.COLUMN_PRIVILEGES WHERE TABLE_SCHEMA = %s AND GRANTEE = %s", ("soc_lab", "'soc_review'@'%'"))
            if set(cursor.fetchall()) != {("incidents", "status", "UPDATE")}:
                raise RuntimeError("Los permisos de columna no coinciden con la politica")
        print("Conexion a MariaDB y permisos limitados: correctos")
    finally:
        connection.rollback()
        connection.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Fallo al comprobar el acceso: " + type(error).__name__)
        raise SystemExit(1)
