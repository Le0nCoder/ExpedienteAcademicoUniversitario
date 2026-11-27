import json
import time
import urllib.request
import urllib.error

API_URL = "http://localhost:8000"
SIEM_URL = "http://localhost:8001"


def request_json(base_url, method, path, payload=None, token=None, extra_headers=None):
    url = f"{base_url}{path}"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8")
        return e.code, json.loads(body) if body else {"error": str(e)}


def banner(titulo):
    print("\n" + "=" * 72)
    print(f" {titulo}")
    print("=" * 72)


def main():
    # -------------------------------------------------------------------------
    # MÓDULO A.1: Registro y Autenticación (Argon2id + Salt + Pepper)
    # -------------------------------------------------------------------------
    banner("MODULO A.1: Registro y Autenticacion Robusta (Argon2id + Salt + Pepper)")
    usuarios = [
        {"username": "admin_escolar", "password": "AdminPassword2026!", "rol": "control_escolar"},
        {"username": "prof_garcia", "password": "DocentePassword2026!", "rol": "docente"},
    ]
    for u in usuarios:
        status, res = request_json(API_URL, "POST", "/auth/register", u)
        print(f"Registro {u['username']} -> HTTP {status}: {res.get('mensaje', res)}")

    _, login_admin = request_json(
        API_URL, "POST", "/auth/login",
        {"username": "admin_escolar", "password": "AdminPassword2026!"}
    )
    token_admin = login_admin["access_token"]

    _, login_docente = request_json(
        API_URL, "POST", "/auth/login",
        {"username": "prof_garcia", "password": "DocentePassword2026!"}
    )
    token_docente = login_docente["access_token"]
    print("Tokens JWT emitidos correctamente para control_escolar y docente.")

    # -------------------------------------------------------------------------
    # MÓDULO A.2: Segregación de Bóveda y Tokenización Opaca
    # -------------------------------------------------------------------------
    banner("MODULO A.2: Alta de Expedientes con Segregacion y Token Opaco")
    expedientes_prueba = [
        {
            "matricula": "20260001",
            "nombre": "Carlos",
            "apellido_paterno": "Mendoza",
            "apellido_materno": "Ruiz",
            "curp": "MERC040512HPLRRL01",
            "correo_institucional": "carlos.mendoza@uni.edu.mx",
            "carrera": "Ingenieria en Sistemas",
            "semestre": 6,
            "edad": 21,
            "codigo_postal": "75700",
            "promedio_general": 9.35,
            "estatus_beca": "Manutencion",
            "observaciones_psicopedagogicas": "Sin incidencias.",
            "calificaciones": {"Ciberseguridad": 9.5, "Bases_de_Datos": 9.2},
        },
        {
            "matricula": "20260002",
            "nombre": "Ana",
            "apellido_paterno": "Salazar",
            "apellido_materno": "Vega",
            "curp": "SAVA050820MPLGZN02",
            "correo_institucional": "ana.salazar@uni.edu.mx",
            "carrera": "Ingenieria en Sistemas",
            "semestre": 6,
            "edad": 20,
            "codigo_postal": "75740",
            "promedio_general": 8.70,
            "estatus_beca": "Sin beca",
            "observaciones_psicopedagogicas": "Seguimiento de tutoria academica.",
            "calificaciones": {"Ciberseguridad": 8.8, "Bases_de_Datos": 8.6},
        },
        {
            "matricula": "20260003",
            "nombre": "Luis",
            "apellido_paterno": "Ortega",
            "apellido_materno": "Paredes",
            "curp": "OEPL011103HPLRRS03",
            "correo_institucional": "luis.ortega@uni.edu.mx",
            "carrera": "Medicina",
            "semestre": 8,
            "edad": 24,
            "codigo_postal": "72000",
            "promedio_general": 9.80,
            "estatus_beca": "Excelencia",
            "observaciones_psicopedagogicas": "Ninguna.",
            "calificaciones": {"Anatomia": 9.8},
        },
    ]

    tokens_creados = []
    for exp in expedientes_prueba:
        status, res = request_json(API_URL, "POST", "/expedientes", exp, token=token_admin)
        tok = res.get("token_opaco")
        tokens_creados.append(tok)
        print(f"Matricula {exp['matricula']} -> Token Opaco: {tok}")

    target_token = tokens_creados[0]

    # -------------------------------------------------------------------------
    # MÓDULO A.3: Control ABAC/OPA, Minimización y Prevención de Function Creep
    # -------------------------------------------------------------------------
    banner("MODULO A.3: Zero Trust OPA (Minimizacion vs Function Creep)")
    st_ok, res_ok = request_json(
        API_URL, "GET", f"/expedientes/{target_token}",
        token=token_docente,
        extra_headers={"X-Purpose": "evaluacion_academica"}
    )
    print(f"Consulta Docente (evaluacion_academica) -> HTTP {st_ok}:")
    print(json.dumps(res_ok, indent=2, ensure_ascii=False))

    st_deny, res_deny = request_json(
        API_URL, "GET", f"/expedientes/{target_token}",
        token=token_docente,
        extra_headers={"X-Purpose": "gestion_escolar"}
    )
    print(f"\nIntento Function Creep Docente (gestion_escolar) -> HTTP {st_deny}: {res_deny}")

    # -------------------------------------------------------------------------
    # MÓDULO B.1: Retención Temporal (TTL) y Purga Automática
    # -------------------------------------------------------------------------
    banner("MODULO B.1: Retencion Temporal (TTL = 5 segundos)")
    exp_temp = dict(expedientes_prueba[0])
    exp_temp["matricula"] = "20269999"
    exp_temp["curp"] = "TEMP030101HPLRRT99"
    exp_temp["ttl_segundos"] = 5

    _, res_temp = request_json(API_URL, "POST", "/expedientes", exp_temp, token=token_admin)
    temp_token = res_temp["token_opaco"]
    print(f"Expediente temporal creado: {temp_token} (expira en 5s). Esperando 6s...")
    time.sleep(6)
    request_json(API_URL, "POST", "/admin/ttl-cleanup", token=token_admin)
    st_ttl, res_ttl = request_json(
        API_URL, "GET", f"/expedientes/{temp_token}",
        token=token_admin,
        extra_headers={"X-Purpose": "gestion_escolar"}
    )
    print(f"Consulta tras expirar TTL -> HTTP {st_ttl}: {res_ttl}")

    # -------------------------------------------------------------------------
    # MÓDULO B.2: Exportación Analítica (Safe Harbor + k-Anonimato + l-Diversidad)
    # -------------------------------------------------------------------------
    banner("MODULO B.2: Exportacion Desidentificada (k=2, l=2)")
    st_ana, res_ana = request_json(
        API_URL, "GET", "/analytics/export?k=2&l=2",
        token=token_admin,
        extra_headers={"X-Purpose": "analitica_investigacion"}
    )
    print(f"Exportacion Analitica -> HTTP {st_ana}:")
    print(json.dumps(res_ana, indent=2, ensure_ascii=False))

    # -------------------------------------------------------------------------
    # MÓDULO B.3: Derechos ARCO y Sanitización Certificada NIST SP 800-88
    # -------------------------------------------------------------------------
    banner("MODULO B.3: Derechos ARCO y Sanitizacion NIST SP 800-88 (JSON + PDF)")
    token_arco = tokens_creados[2]
    st_arco, res_arco = request_json(
        API_URL, "DELETE", f"/arco/cancelacion/{token_arco}",
        payload={"motivo": "Solicitud formal de cancelacion de datos personales (ARCO)"},
        token=token_admin,
        extra_headers={"X-Purpose": "ejercicio_arco"}
    )
    print(f"Sanitizacion NIST SP 800-88 -> HTTP {st_arco}:")
    print(json.dumps(res_arco, indent=2, ensure_ascii=False))

    # -------------------------------------------------------------------------
    # MÓDULO C.2 y C.3: Auditoría RFC 5424, Sanitización Regex y Correlación SIEM
    # -------------------------------------------------------------------------
    banner("MODULO C: Correlacion SIEM en Tiempo Real y Sanitizacion Regex")
    print("Simulando 5 intentos fallidos de inicio de sesion (Fuerza Bruta)...")
    for _ in range(5):
        request_json(
            API_URL, "POST", "/auth/login",
            {"username": "prof_garcia", "password": "ClaveErronea123!"}
        )

    print("Simulando 5 consultas masivas de expedientes en ventana corta...")
    for _ in range(5):
        request_json(
            API_URL, "GET", f"/expedientes/{target_token}",
            token=token_admin,
            extra_headers={"X-Purpose": "gestion_escolar"}
        )

    time.sleep(1)
    _, alertas = request_json(SIEM_URL, "GET", "/alerts")
    print("\nAlertas de Seguridad Correlacionadas en el SIEM:")
    print(json.dumps(alertas, indent=2, ensure_ascii=False))

    _, logs = request_json(SIEM_URL, "GET", "/logs")
    print(f"\nTotal de eventos RFC 5424 almacenados en SIEM: {logs.get('total')}")
    print("Ultimos 3 eventos sanitizados (verificacion de redaccion de CURP/Passwords):")
    for entry in logs.get("logs", [])[-3:]:
        print(" ->", entry["rfc5424_sanitized"])


if __name__ == "__main__":
    main()
