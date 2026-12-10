import os, secrets, hmac, hashlib, base64, json, time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse
import psycopg2, psycopg2.extras
from flask import Flask, request, jsonify, session, redirect, render_template_string
from markupsafe import escape

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,
)
FIRMA_SECRET = os.environ["FIRMA_SECRET"]
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]

def _preparar_dsn(url: str) -> str:
    url = url.replace("postgres://", "postgresql://", 1)
    host = urlparse(url).hostname or ""
    interno = host.startswith("dpg-") or host in ("localhost", "127.0.0.1")
    if not interno and "sslmode=" not in url:
        url += ("&" if "?" in url else "?") + "sslmode=require"
    return url

DSN = _preparar_dsn(os.environ["DATABASE_URL"])

_esquema_listo = False
_LIMITE = {}

def ahora():
    return datetime.now(timezone.utc)

@contextmanager
def db():
    conn = psycopg2.connect(DSN, cursor_factory=psycopg2.extras.RealDictCursor, connect_timeout=10)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def limitar(ip, maximo=60, ventana=60):
    t = time.time()
    cubo = _LIMITE.get(ip)
    if len(_LIMITE) > 5000:
        _LIMITE.clear()
    if not cubo or t - cubo[0] > ventana:
        _LIMITE[ip] = [t, 1]
        return True
    cubo[1] += 1
    return cubo[1] <= maximo

def ip_cliente():
    cabecera = request.headers.get("X-Forwarded-For", "")
    return cabecera.split(",")[0].strip() or (request.remote_addr or "?")

@app.before_request
def preparar_esquema():
    global _esquema_listo
    if _esquema_listo:
        return
    with db() as c, c.cursor() as cur:
        cur.execute("""CREATE TABLE IF NOT EXISTS licencias (
            id SERIAL PRIMARY KEY, clave TEXT UNIQUE NOT NULL, plan TEXT, hwid TEXT,
            activa BOOLEAN DEFAULT TRUE, creada TIMESTAMPTZ DEFAULT NOW(),
            activada TIMESTAMPTZ, expira TIMESTAMPTZ NOT NULL)""")
    _esquema_listo = True

def firmar(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    sig = hmac.new(FIRMA_SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"

def nueva_clave() -> str:
    alfabeto = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    bloques = ["".join(secrets.choice(alfabeto) for _ in range(5)) for _ in range(4)]
    return "JSC-" + "-".join(bloques)

def login_requerido(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("admin"):
            return redirect("/admin/login")
        return f(*a, **k)
    return w

def resolver(clave, hwid):
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT * FROM licencias WHERE clave=%s", (clave,))
        lic = cur.fetchone()
        if not lic:
            return {"estado": "invalida", "mensaje": "Licencia inexistente."}, 404
        if not lic["activa"]:
            return {"estado": "revocada", "mensaje": "Licencia revocada."}, 403
        if lic["expira"] < ahora():
            return {"estado": "expirada", "mensaje": "Licencia expirada."}, 403
        if lic["hwid"] and lic["hwid"] != hwid:
            return {"estado": "hwid", "mensaje": "Licencia atada a otro equipo."}, 409
        if not lic["hwid"]:
            cur.execute("UPDATE licencias SET hwid=%s, activada=%s WHERE id=%s",
                        (hwid, ahora(), lic["id"]))
        dias = (lic["expira"] - ahora()).days
        token = firmar({"clave": clave, "hwid": hwid, "exp": int(time.time()) + 43200})
        return {"estado": "activa", "token": token, "expira": lic["expira"].isoformat(),
                "dias": dias, "plan": lic["plan"], "mensaje": f"Licencia activa · {dias} días."}, 200

@app.get("/health")
def health():
    return jsonify(estado="ok")

@app.post("/api/v1/validar")
@app.post("/api/v1/activar")
def validar():
    if not limitar(ip_cliente()):
        return jsonify(estado="red", mensaje="Demasiadas peticiones."), 429
    d = request.get_json(silent=True) or {}
    clave, hwid = (d.get("clave") or "").strip().upper(), (d.get("hwid") or "").strip()
    if not clave or not hwid:
        return jsonify(estado="invalida", mensaje="Faltan datos."), 400
    try:
        cuerpo, codigo = resolver(clave, hwid)
    except psycopg2.Error:
        return jsonify(estado="red", mensaje="Servicio no disponible."), 503
    return jsonify(cuerpo), codigo

@app.post("/api/v1/heartbeat")
def heartbeat():
    return validar()

PLANTILLA = """<!doctype html><html><head><meta charset="utf-8"><title>Panel</title>
<style>body{background:#0b0b0b;color:#eee;font-family:system-ui;margin:0;padding:24px}
a,button{color:#fff}table{width:100%;border-collapse:collapse;font-size:13px}
th,td{border-bottom:1px solid #262626;padding:8px;text-align:left}
input,select{background:#151515;color:#eee;border:1px solid #333;padding:6px;border-radius:4px}
.ok{color:#39c46b}.mal{color:#e03b3b}.caja{background:#121212;border:1px solid #222;padding:16px;border-radius:8px;margin-bottom:20px}
button{background:#1d1d1d;border:1px solid #333;padding:6px 10px;border-radius:4px;cursor:pointer}</style>
</head><body>{{ cuerpo|safe }}</body></html>"""

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        recibida = (request.form.get("password") or "").encode()
        if hmac.compare_digest(recibida, ADMIN_PASSWORD.encode()):
            session["admin"] = True
            return redirect("/admin")
        return render_template_string(PLANTILLA, cuerpo="<p class='mal'>Contraseña incorrecta.</p>")
    return render_template_string(PLANTILLA, cuerpo="""
        <div class="caja"><h3>Acceso</h3><form method="post">
        <input type="password" name="password" placeholder="Contraseña" autofocus>
        <button>Entrar</button></form></div>""")

@app.get("/admin")
@login_requerido
def admin():
    with db() as c, c.cursor() as cur:
        cur.execute("SELECT * FROM licencias ORDER BY creada DESC LIMIT 300")
        filas = cur.fetchall()
    cuerpo = """<div class="caja"><h3>Crear licencias</h3><form method="post" action="/admin/crear">
        <select name="dias"><option value="1">1 día</option><option value="7">7 días</option>
        <option value="30" selected>30 días</option><option value="90">90 días</option>
        <option value="365">365 días</option><option value="0">Permanente</option></select>
        <input type="number" name="cantidad" value="1" min="1" max="50" style="width:70px">
        <input name="plan" placeholder="Plan / nota" style="width:160px">
        <button>Generar</button></form></div>
        <table><tr><th>Clave</th><th>Plan</th><th>HWID</th><th>Expira</th><th>Estado</th><th></th></tr>"""
    for f in filas:
        estado = ("<span class='mal'>REVOCADA</span>" if not f["activa"]
                  else "<span class='mal'>EXPIRADA</span>" if f["expira"] < ahora()
                  else "<span class='ok'>ACTIVA</span>")
        cuerpo += f"""<tr><td><code>{escape(f['clave'])}</code></td><td>{escape(f['plan'] or '-')}</td>
        <td>{(f['hwid'] or '')[:16]}</td><td>{f['expira']:%Y-%m-%d}</td><td>{estado}</td><td>
        <form method="post" action="/admin/accion" style="display:inline">
        <input type="hidden" name="id" value="{f['id']}">
        <button name="op" value="reset">Liberar HWID</button>
        <button name="op" value="extender">+30d</button>
        <button name="op" value="revocar">Revocar</button></form></td></tr>"""
    return render_template_string(PLANTILLA, cuerpo=cuerpo + "</table>")

@app.post("/admin/crear")
@login_requerido
def admin_crear():
    try:
        dias = max(int(request.form.get("dias", 30)), 0)
        cantidad = min(max(int(request.form.get("cantidad", 1)), 1), 50)
    except ValueError:
        dias, cantidad = 30, 1
    expira = ahora() + timedelta(days=dias) if dias else datetime(2099, 1, 1, tzinfo=timezone.utc)
    plan = (request.form.get("plan") or "").strip()[:60] or None
    with db() as c, c.cursor() as cur:
        for _ in range(cantidad):
            cur.execute("INSERT INTO licencias (clave, plan, expira) VALUES (%s,%s,%s)",
                        (nueva_clave(), plan, expira))
    return redirect("/admin")

@app.post("/admin/accion")
@login_requerido
def admin_accion():
    op, lid = request.form["op"], int(request.form["id"])
    sql = {"reset": "UPDATE licencias SET hwid=NULL WHERE id=%s",
           "extender": "UPDATE licencias SET expira=expira+interval '30 days' WHERE id=%s",
           "revocar": "UPDATE licencias SET activa=FALSE WHERE id=%s"}[op]
    with db() as c, c.cursor() as cur:
        cur.execute(sql, (lid,))
    return redirect("/admin")

@app.get("/")
def inicio():
    return jsonify(servicio="licencias-extractor", estado="ok")
