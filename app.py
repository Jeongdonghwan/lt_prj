"""모바일 청첩장 서버 — 정적 페이지 + 방명록 / RSVP / 하트 / 게스트스냅(하객 사진) + 관리자 화면.

실행:  ADMIN_PW=비밀번호 python app.py        (기본 포트 18432)
데이터: data/wedding.db (SQLite), data/snaps/ (하객이 올린 사진 원본)
"""
import os, secrets, sqlite3, hashlib, hmac, io, time, zipfile
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from flask import Flask, request, jsonify, send_from_directory, session, abort, send_file

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
SNAPS = os.path.join(DATA, "snaps")
os.makedirs(SNAPS, exist_ok=True)

KST = timezone(timedelta(hours=9))
WEDDING = datetime(2027, 3, 21, 14, 30, tzinfo=KST)
# 게스트스냅 업로드 기간: 예식 당일 0시 ~ 예식 후 7일. SNAP_ALWAYS=1 이면 항상 열림(시안 확인용).
SNAP_FROM = WEDDING.replace(hour=0, minute=0)
SNAP_UNTIL = WEDDING + timedelta(days=7)
SNAP_ALWAYS = os.environ.get("SNAP_ALWAYS") == "1"
CLOSE_AT = WEDDING + timedelta(days=30)   # 예식 한 달 뒤 청첩장을 닫는다
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"   # nginx 뒤에 둘 때만 1 (X-Real-IP 를 믿는다)
MAX_SNAPS = 3000                          # 하객 사진 전체 상한(디스크 보호)
MAX_FILE = 25 * 1024 * 1024      # 사진 1장 25MB
MAX_PER_UPLOAD = 20

ADMIN_PW = os.environ.get("ADMIN_PW") or secrets.token_urlsafe(9)

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE * MAX_PER_UPLOAD
# 세션 서명 키: 재시작해도 로그인 유지되도록 파일에 보관
_key = os.path.join(DATA, ".secret")
if not os.path.exists(_key):
    with open(_key, "w") as f:
        f.write(secrets.token_hex(32))
app.secret_key = open(_key).read()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def db():
    con = sqlite3.connect(os.path.join(DATA, "wedding.db"))
    con.row_factory = sqlite3.Row
    return con


with db() as c:
    c.executescript("""
    create table if not exists guestbook(id integer primary key, name text, msg text, pw text, at text);
    create table if not exists rsvp(id integer primary key, side text, go text, meal text, name text, n text, tel text, at text);
    create table if not exists snaps(id integer primary key, file text, orig text, name text, size integer, at text);
    create table if not exists kv(k text primary key, v integer);
    insert or ignore into kv values('hearts', 0);
    """)

# ── 스팸 방지: IP 별로 일정 시간 안의 요청 수를 센다 (메모리, 워커 1개 기준) ──
_hits = defaultdict(deque)


def client_ip():
    return (request.headers.get("X-Real-IP") if TRUST_PROXY else None) or request.remote_addr or "?"


def limited(kind, n, sec):
    """같은 IP가 sec 초 안에 kind 를 n 번 넘게 하면 True"""
    q = _hits[(kind, client_ip())]; t0 = time.time()
    while q and q[0] < t0 - sec:
        q.popleft()
    if len(q) >= n:
        return True
    q.append(t0)
    return False


def closed():
    return datetime.now(KST) > CLOSE_AT


@app.after_request
def no_index(r):
    r.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"   # 검색엔진 수집 차단
    r.headers["X-Content-Type-Options"] = "nosniff"
    return r


@app.get("/robots.txt")
def robots():
    return app.response_class("User-agent: *\nDisallow: /\n", mimetype="text/plain")


CLOSED_PAGE = """<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>정동환 ♥ 방주민</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#fffdf8;color:#1d1a17;font-family:serif;text-align:center;line-height:2">
<div><p style="font-size:18px">정동환 ♥ 방주민</p><p>축복해 주신 모든 분들께 감사드립니다.<br>모바일 청첩장은 마감되었습니다.</p></div></body></html>"""


now = lambda: datetime.now(KST).strftime("%Y-%m-%d %H:%M:%S")
pw_hash = lambda p: hashlib.sha256(("wed:" + p).encode()).hexdigest()
clean = lambda s, n: (s or "").strip()[:n]


def snap_state():
    t = datetime.now(KST)
    if SNAP_ALWAYS or SNAP_FROM <= t <= SNAP_UNTIL:
        return "open"
    return "before" if t < SNAP_FROM else "closed"


# ── 페이지 ──
@app.get("/")
def index():
    if closed():
        return CLOSED_PAGE
    return send_from_directory(BASE, "index.html")


@app.get("/assets/<path:fn>")
def assets(fn):
    return send_from_directory(os.path.join(BASE, "assets"), fn, conditional=True)   # 음악·사진 (Range 요청 지원)


@app.get("/admin")
def admin_page():
    return send_from_directory(BASE, "admin.html")


# ── 공개 API ──
@app.get("/api/state")
def state():
    with db() as c:
        gb = [dict(r) for r in c.execute("select id,name,msg,at from guestbook order by id desc")]
    return jsonify(guestbook=gb, snap=snap_state(), snapUntil=SNAP_UNTIL.strftime("%Y-%m-%d"))


@app.post("/api/guestbook")
def gb_add():
    j = request.get_json(silent=True) or {}
    name, msg, pw = clean(j.get("name"), 10), clean(j.get("msg"), 120), clean(j.get("pw"), 12)
    if not (name and msg and pw) or j.get("website") or closed():
        abort(400)
    if limited("gb", 3, 600):
        abort(429)
    with db() as c:
        c.execute("insert into guestbook(name,msg,pw,at) values(?,?,?,?)", (name, msg, pw_hash(pw), now()))
    return jsonify(ok=True)


@app.post("/api/guestbook/<int:i>/delete")
def gb_del(i):
    pw = clean((request.get_json(silent=True) or {}).get("pw"), 12)
    if not session.get("admin") and limited("gbdel", 8, 600):
        abort(429)
    with db() as c:
        r = c.execute("select pw from guestbook where id=?", (i,)).fetchone()
        if not r:
            abort(404)
        if not (session.get("admin") or hmac.compare_digest(r["pw"], pw_hash(pw))):
            abort(403)
        c.execute("delete from guestbook where id=?", (i,))
    return jsonify(ok=True)


@app.post("/api/rsvp")
def rsvp():
    j = request.get_json(silent=True) or {}
    name = clean(j.get("name"), 20)
    if not name or j.get("side") not in ("신랑측", "신부측") or j.get("go") not in ("참석", "미참석") or j.get("website") or closed():
        abort(400)
    if limited("rsvp", 5, 600):
        abort(429)
    with db() as c:
        c.execute("insert into rsvp(side,go,meal,name,n,tel,at) values(?,?,?,?,?,?,?)",
                  (j["side"], j["go"], clean(j.get("meal"), 10), name, clean(str(j.get("n", "")), 3), clean(j.get("tel"), 20), now()))
    return jsonify(ok=True)


# 파일 앞머리(매직 넘버)로 진짜 사진·영상인지 확인 — 확장자만 믿지 않는다
def sniff(head):
    if head[:3] == b"\xff\xd8\xff": return ".jpg"
    if head[:8] == b"\x89PNG\r\n\x1a\n": return ".png"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP": return ".webp"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim", b"heis"): return ".heic"
        return ".mp4" if brand != b"qt  " else ".mov"
    return None


@app.post("/api/snap")
def snap_upload():
    if snap_state() != "open":
        abort(403)
    if limited("snap", 15, 600):
        abort(429)
    if len(os.listdir(SNAPS)) >= MAX_SNAPS:
        abort(507)
    files = request.files.getlist("files")[:MAX_PER_UPLOAD]
    name = clean(request.form.get("name"), 10)
    saved = 0
    with db() as c:
        for f in files:
            ext = sniff(f.stream.read(16)); f.stream.seek(0)
            if not ext:
                continue
            fn = datetime.now(KST).strftime("%m%d_%H%M%S_") + secrets.token_hex(4) + ext
            path = os.path.join(SNAPS, fn)
            f.save(path)
            size = os.path.getsize(path)
            if size > MAX_FILE:
                os.remove(path); continue
            c.execute("insert into snaps(file,orig,name,size,at) values(?,?,?,?,?)", (fn, clean(f.filename, 80), name, size, now()))
            saved += 1
    if not saved:
        abort(400)
    return jsonify(ok=True, saved=saved)


# ── 관리자 ──
def need_admin():
    if not session.get("admin"):
        abort(401)


@app.post("/api/admin/login")
def login():
    if limited("login", 6, 600):          # 비밀번호 무작위 대입 차단
        abort(429)
    if hmac.compare_digest(clean((request.get_json(silent=True) or {}).get("pw"), 64), ADMIN_PW):
        session["admin"] = True
        session.permanent = True
        return jsonify(ok=True)
    abort(403)


@app.post("/api/admin/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/admin/all")
def admin_all():
    need_admin()
    with db() as c:
        q = lambda s: [dict(r) for r in c.execute(s)]
        return jsonify(rsvp=q("select * from rsvp order by id desc"),
                       guestbook=q("select id,name,msg,at from guestbook order by id desc"),
                       snaps=q("select * from snaps order by id desc"))


@app.get("/api/admin/snap/<path:fn>")
def admin_snap(fn):
    need_admin()
    return send_from_directory(SNAPS, fn)   # send_from_directory가 경로 탈출(../)을 막는다


@app.post("/api/admin/snap/<int:i>/delete")
def admin_snap_del(i):
    need_admin()
    with db() as c:
        r = c.execute("select file from snaps where id=?", (i,)).fetchone()
        if not r:
            abort(404)
        p = os.path.join(SNAPS, os.path.basename(r["file"]))
        if os.path.exists(p):
            os.remove(p)
        c.execute("delete from snaps where id=?", (i,))
    return jsonify(ok=True)


@app.post("/api/admin/rsvp/<int:i>/delete")
def admin_rsvp_del(i):
    need_admin()
    with db() as c:
        c.execute("delete from rsvp where id=?", (i,))
    return jsonify(ok=True)


@app.get("/api/admin/snaps.zip")
def admin_zip():
    need_admin()
    # ponytail: 메모리에 zip을 만든다. 사진이 수 GB가 되면 디스크 임시파일/스트리밍으로 바꿀 것
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for fn in sorted(os.listdir(SNAPS)):
            z.write(os.path.join(SNAPS, fn), fn)
    buf.seek(0)
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name="guest-snaps.zip")


@app.get("/api/admin/rsvp.csv")
def admin_csv():
    need_admin()
    with db() as c:
        rows = c.execute("select side,go,meal,name,n,tel,at from rsvp order by id").fetchall()
    out = "﻿구분,참석,식사,성함,인원,연락처,시각\n" + "\n".join(",".join('"%s"' % str(v or "").replace('"', '""') for v in r) for r in rows)
    return app.response_class(out, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=rsvp.csv"})


def demo():
    """python app.py demo — 핵심 경로 자가 점검"""
    assert sniff(b"\xff\xd8\xff\xe0" + b"0" * 12) == ".jpg"
    assert sniff(b"<html><script>" + b"0" * 8) is None          # 사진이 아닌 파일 거부
    assert sniff(b"\x00\x00\x00\x18ftypheic" + b"0" * 4) == ".heic"
    c = app.test_client()
    assert c.get("/api/admin/all").status_code == 401            # 로그인 없이 관리자 불가
    assert c.post("/api/admin/login", json={"pw": "wrong"}).status_code == 403
    assert c.post("/api/rsvp", json={"side": "x", "go": "참석", "name": "a"}).status_code == 400
    assert c.get("/api/admin/snap/../wedding.db").status_code in (401, 404)
    assert c.post("/api/guestbook", json={"name": "a", "msg": "b", "pw": "c", "website": "spam"}).status_code == 400   # 숨은 칸을 채우면 거부
    codes = [c.post("/api/admin/login", json={"pw": "x"}).status_code for _ in range(8)]
    assert 429 in codes, codes                                   # 로그인 반복 시도 차단
    assert c.get("/").headers["X-Robots-Tag"].startswith("noindex")
    assert b"Disallow: /" in c.get("/robots.txt").data
    print("ok")


if __name__ == "__main__":
    import sys
    if "demo" in sys.argv:
        demo()
    else:
        if not os.environ.get("ADMIN_PW"):
            print(f"[관리자 비밀번호] {ADMIN_PW}  (ADMIN_PW 환경변수로 고정하세요)  →  /admin")
        app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 18432)))
