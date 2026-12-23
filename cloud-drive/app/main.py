import hashlib, re, hmac, json, mimetypes, os, secrets, shutil, sqlite3, threading, time, uuid
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse

BASE = Path(__file__).resolve().parent.parent
DATA = BASE / "data"; FILES = DATA/"files"; TRASH = DATA/"trash"; TMP = DATA/"tmp"; BACKUPS = DATA/"backups"
DB = DATA/"drive.db"
for d in (FILES, TRASH, TMP, BACKUPS, BASE/"logs"): d.mkdir(parents=True, exist_ok=True)

def load_env():
    env={}
    p=BASE/".env"
    if p.exists():
        for line in p.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k,v=line.split("=",1); env[k.strip()]=v.strip()
    return env
ENV=load_env()
SECRET=ENV.get("SECRET_KEY","")
ADMIN_USER=ENV.get("ADMIN_USERNAME","admin")
PW_HASH=ENV.get("ADMIN_PASSWORD_HASH","")
SESSION_TTL=int(ENV.get("SESSION_TTL_SECONDS","86400"))
MAX_UPLOAD=int(ENV.get("MAX_UPLOAD_BYTES", str(20*1024**3)))
if not SECRET or not PW_HASH: raise RuntimeError(".env missing SECRET_KEY/ADMIN_PASSWORD_HASH")

app=FastAPI(title="Muse Cloud Drive", docs_url=None, redoc_url=None, openapi_url=None)

def now(): return datetime.now(timezone.utc).isoformat()
def db():
    c=sqlite3.connect(DB, timeout=30); c.row_factory=sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA foreign_keys=ON"); return c
def init_db():
    with closing(db()) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,parent_id TEXT,name TEXT NOT NULL,is_dir INTEGER NOT NULL,
        storage_name TEXT,size INTEGER NOT NULL DEFAULT 0,sha256 TEXT,mime TEXT,trashed INTEGER NOT NULL DEFAULT 0,
        trashed_at TEXT,created_at TEXT,modified_at TEXT);
        CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_id,trashed);
        CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY,filename TEXT,parent_id TEXT,total_size INTEGER,
        chunk_size INTEGER,total_chunks INTEGER,received TEXT,sha256 TEXT,tmp_name TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,action TEXT,detail TEXT,ip TEXT);
        CREATE TABLE IF NOT EXISTS login_attempts(ip TEXT,ts REAL,ok INTEGER);
        CREATE TABLE IF NOT EXISTS shares(id TEXT PRIMARY KEY,node_id TEXT,token_hash TEXT UNIQUE,
        expires_at REAL,max_downloads INTEGER,downloads INTEGER NOT NULL DEFAULT 0,created_at TEXT);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
        CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,kind TEXT,title TEXT,body TEXT,is_read INTEGER NOT NULL DEFAULT 0);
        """)
        cols={r[1] for r in c.execute("PRAGMA table_info(nodes)")}
        if "favorite" not in cols: c.execute("ALTER TABLE nodes ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0")
        if "pinned" not in cols: c.execute("ALTER TABLE nodes ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")
        if "last_accessed_at" not in cols: c.execute("ALTER TABLE nodes ADD COLUMN last_accessed_at TEXT")
        scols={r[1] for r in c.execute("PRAGMA table_info(shares)")}
        if "password_hash" not in scols: c.execute("ALTER TABLE shares ADD COLUMN password_hash TEXT")
        c.commit()
init_db()

def log(action,detail="",ip=""):
    try:
        with closing(db()) as c:
            c.execute("INSERT INTO logs(ts,action,detail,ip) VALUES(?,?,?,?)",(now(),action,str(detail)[:500],ip)); c.commit()
    except Exception: pass

def notify(kind,title,body=""):
    try:
        with closing(db()) as c:
            c.execute("INSERT INTO notifications(ts,kind,title,body) VALUES(?,?,?,?)",(now(),kind,title,body)); c.commit()
    except Exception: pass
# ---------- auth ----------
def verify_pw(pw):
    try:
        algo,iters,salt,digest=PW_HASH.split("$")
        calc=hashlib.pbkdf2_hmac("sha256",pw.encode(),bytes.fromhex(salt),int(iters)).hex()
        return hmac.compare_digest(calc,digest)
    except Exception: return False
def session_epoch():
    try:
        with closing(db()) as c:
            row=c.execute("SELECT value FROM settings WHERE key='session_epoch'").fetchone()
        return int(row[0]) if row else 0
    except Exception: return 0
def make_session():
    exp=str(int(time.time())+SESSION_TTL); nonce=secrets.token_hex(8)
    payload=f"{exp}.{nonce}.{session_epoch()}"
    sig=hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"
def check_session(tok):
    if not tok: return False
    parts=tok.split(".")
    if len(parts)==3:  # legacy session, valid only before any password change
        if session_epoch()!=0: return False
        exp,nonce,sig=parts; payload=f"{exp}.{nonce}"
    elif len(parts)==4:
        exp,nonce,epoch,sig=parts; payload=f"{exp}.{nonce}.{epoch}"
        if int(epoch)!=session_epoch(): return False
    else: return False
    good=hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig,good) and int(exp)>time.time()
def csrf_for(tok):
    return hmac.new(SECRET.encode(),("csrf:"+tok).encode(),hashlib.sha256).hexdigest()
def api_token_ok(req:Request):
    auth=req.headers.get("authorization","")
    if not auth.startswith("Bearer "): return False
    digest=hashlib.sha256(auth[7:].strip().encode()).hexdigest()
    with closing(db()) as c:
        row=c.execute("SELECT value FROM settings WHERE key='api_token_hash'").fetchone()
    return bool(row) and hmac.compare_digest(digest,row[0])
def require_auth(req:Request):
    if api_token_ok(req): return "api"
    tok=req.cookies.get("session","")
    if not check_session(tok): raise HTTPException(401,"未登录或会话已过期")
    return tok
def require_csrf(req:Request):
    tok=require_auth(req)
    if tok=="api": return  # Bearer token auth is not cookie-based, no CSRF surface
    sent=req.headers.get("x-csrf-token","")
    if not hmac.compare_digest(sent,csrf_for(tok)): raise HTTPException(403,"CSRF 校验失败")

@app.middleware("http")
async def security_headers(req,call_next):
    r=await call_next(req)
    r.headers["X-Content-Type-Options"]="nosniff"; r.headers["X-Frame-Options"]="SAMEORIGIN"
    r.headers["Referrer-Policy"]="no-referrer"
    r.headers["Content-Security-Policy"]="default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-src 'self' blob:"
    return r

@app.get("/health")
def health():
    try:
        with closing(db()) as c: c.execute("SELECT 1")
        u=shutil.disk_usage(DATA)
        return {"status":"ok","time":now(),"disk_free":u.free}
    except Exception as e: return JSONResponse({"status":"error","detail":str(e)},500)

@app.post("/api/login")
async def login(req:Request):
    body=await req.json(); ip=req.client.host if req.client else "?"
    cutoff=time.time()-600
    with closing(db()) as c:
        c.execute("DELETE FROM login_attempts WHERE ts<?",(cutoff,))
        fails=c.execute("SELECT COUNT(*) FROM login_attempts WHERE ip=? AND ok=0 AND ts>=?",(ip,cutoff)).fetchone()[0]
        c.commit()
    if fails>=5:
        log("login_rate_limited",ip,ip); raise HTTPException(429,"登录尝试过多，请 10 分钟后再试")
    ok = hmac.compare_digest(str(body.get("username","")),ADMIN_USER) and verify_pw(str(body.get("password","")))
    with closing(db()) as c:
        c.execute("INSERT INTO login_attempts VALUES(?,?,?)",(ip,time.time(),1 if ok else 0)); c.commit()
    if not ok:
        log("login_fail",body.get("username",""),ip); raise HTTPException(401,"用户名或密码错误")
    tok=make_session(); log("login_ok",ADMIN_USER,ip)
    r=JSONResponse({"ok":True,"csrf":csrf_for(tok),"expires_in":SESSION_TTL})
    r.set_cookie("session",tok,max_age=SESSION_TTL,httponly=True,samesite="lax",path="/")
    return r
@app.post("/api/change-password")
async def change_password(req:Request):
    require_csrf(req)
    if req.headers.get("authorization","").startswith("Bearer "):
        raise HTTPException(403,"API 令牌不能修改密码，请登录后台操作")
    body=await req.json()
    current=str(body.get("current_password","")); new=str(body.get("new_password",""))
    if not verify_pw(current): raise HTTPException(401,"当前密码不正确")
    if len(new)<6: raise HTTPException(400,"新密码至少 6 位")
    if new==current: raise HTTPException(400,"新密码不能与当前密码相同")
    salt=secrets.token_hex(16); iters=600000
    digest=hashlib.pbkdf2_hmac("sha256",new.encode(),bytes.fromhex(salt),iters).hex()
    new_hash=f"pbkdf2_sha256${iters}${salt}${digest}"
    env_path=BASE/".env"; lines=env_path.read_text().splitlines()
    lines=[("ADMIN_PASSWORD_HASH="+new_hash) if l.startswith("ADMIN_PASSWORD_HASH=") else l for l in lines]
    env_path.write_text("\n".join(lines)+"\n"); env_path.chmod(0o600)
    global PW_HASH; PW_HASH=new_hash
    login_file=BASE/"LOGIN.txt"
    if login_file.exists():
        txt=login_file.read_text()
        import re as _re
        txt=_re.sub(r"密码: \S+", "密码: "+new, txt)
        login_file.write_text(txt); login_file.chmod(0o600)
    with closing(db()) as c:
        epoch=session_epoch()+1
        c.execute("INSERT INTO settings(key,value) VALUES('session_epoch',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(str(epoch),))
        c.commit()
    log("password_changed",ADMIN_USER,req.client.host if req.client else "")
    notify("security","登录密码已修改","其他设备的登录会话已失效")
    r=JSONResponse({"ok":True,"message":"密码修改成功，请用新密码重新登录"})
    r.delete_cookie("session",path="/")
    return r
@app.post("/api/logout")
def logout(req:Request):
    require_csrf(req); log("logout","",req.client.host if req.client else "")
    r=JSONResponse({"ok":True}); r.delete_cookie("session",path="/"); return r
@app.get("/api/me")
def me(req:Request):
    tok=require_auth(req); return {"username":ADMIN_USER,"csrf":csrf_for(tok) if tok!="api" else ""}

# ---------- helpers ----------
BAD=set('/\\\x00')
def clean_name(name):
    name=str(name or "").strip()
    if not name or name in (".","..") or any(ch in BAD for ch in name) or len(name)>255:
        raise HTTPException(400,"文件名不合法")
    return name
def get_node(c,nid,trashed=None):
    q="SELECT * FROM nodes WHERE id=?"; args=[nid]
    if trashed is not None: q+=" AND trashed=?"; args.append(trashed)
    row=c.execute(q,args).fetchone()
    if not row: raise HTTPException(404,"文件不存在")
    return row
def check_parent(c,pid):
    if pid in (None,"","root"): return None
    row=get_node(c,pid,trashed=0)
    if not row["is_dir"]: raise HTTPException(400,"目标不是文件夹")
    return pid
def unique_name(c,parent_id,name,exclude=None):
    base,ext=os.path.splitext(name); cand=name; i=1
    while True:
        row=c.execute("SELECT id FROM nodes WHERE parent_id IS ? AND name=? AND trashed=0",(parent_id,cand)).fetchone() \
            if parent_id is None else c.execute("SELECT id FROM nodes WHERE parent_id=? AND name=? AND trashed=0",(parent_id,cand)).fetchone()
        if not row or row[0]==exclude: return cand
        i+=1; cand=f"{base} ({i}){ext}"
def node_dict(r):
    return {"id":r["id"],"parent_id":r["parent_id"],"name":r["name"],"is_dir":bool(r["is_dir"]),
            "size":r["size"],"sha256":r["sha256"],"mime":r["mime"],"trashed":bool(r["trashed"]),
            "created_at":r["created_at"],"modified_at":r["modified_at"],
            "favorite":bool(r["favorite"]) if "favorite" in r.keys() else False,
            "pinned":bool(r["pinned"]) if "pinned" in r.keys() else False,
            "last_accessed_at":r["last_accessed_at"] if "last_accessed_at" in r.keys() else None}
def descendants(c,nid):
    out=[nid]; stack=[nid]
    while stack:
        cur=stack.pop()
        for (child,) in c.execute("SELECT id FROM nodes WHERE parent_id=?",(cur,)):
            out.append(child); stack.append(child)
    return out
def dir_size(p):
    total=0
    for root,dirs,files in os.walk(p):
        for f in files:
            try: total+=os.path.getsize(os.path.join(root,f))
            except OSError: pass
    return total

# ---------- listing / search / disk ----------
@app.get("/api/files")
def list_files(req:Request,parent_id:str="",q:str="",sort:str="name",order:str="asc",kind:str="",trashed:int=0,view:str="",limit:int=0,offset:int=0):
    require_auth(req)
    with closing(db()) as c:
        if view=="favorites":
            rows=c.execute("SELECT * FROM nodes WHERE trashed=0 AND favorite=1 ORDER BY modified_at DESC").fetchall()
        elif view=="recent":
            rows=c.execute("""SELECT * FROM nodes WHERE trashed=0 AND last_accessed_at IS NOT NULL
                              ORDER BY last_accessed_at DESC LIMIT 50""").fetchall()
        elif q:
            rows=c.execute("SELECT * FROM nodes WHERE trashed=? AND name LIKE ? ESCAPE '\\'",
                           (trashed,"%"+q.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%")).fetchall()
        elif trashed:
            rows=c.execute("SELECT * FROM nodes WHERE trashed=1").fetchall()
            ids={r["id"] for r in rows}
            rows=[r for r in rows if r["parent_id"] not in ids]  # only top trashed items
        else:
            pid=check_parent(c,parent_id) if parent_id else None
            if pid is None: rows=c.execute("SELECT * FROM nodes WHERE parent_id IS NULL AND trashed=0").fetchall()
            else: rows=c.execute("SELECT * FROM nodes WHERE parent_id=? AND trashed=0",(pid,)).fetchall()
    items=[node_dict(r) for r in rows]
    if kind:
        def match(it):
            m=it["mime"] or ""
            ext=(it["name"].rsplit(".",1)[-1].lower() if "." in it["name"] else "")
            return {"image":m.startswith("image/"),"video":m.startswith("video/") or ext in ("mkv","avi","wmv","flv","rmvb","ts"),
                    "audio":m.startswith("audio/") or ext in ("flac","wma","ape","opus"),
                    "pdf":m=="application/pdf","text":m.startswith("text/") or ext in ("json","md","py","log","csv","xml","yml","yaml"),
                    "doc":ext in ("doc","docx","xls","xlsx","ppt","pptx","pdf","txt","md"),
                    "archive":ext in ("zip","rar","7z","tar","gz","xz","bz2"),
                    "program":ext in ("exe","apk","msi","dmg","deb","rpm","iso","img"),
                    "folder":it["is_dir"]}.get(kind,True)
        items=[i for i in items if match(i)]
    key={"name":lambda x:x["name"].lower(),"size":lambda x:x["size"],"modified":lambda x:x["modified_at"] or "","created":lambda x:x["created_at"] or "","type":lambda x:(x["mime"] or "")}.get(sort,lambda x:x["name"].lower())
    items.sort(key=lambda x:(not x["is_dir"],key(x)),reverse=(order=="desc"))
    if order=="desc": items.sort(key=lambda x:not x["is_dir"])  # folders stay first
    items.sort(key=lambda x:not x.get("pinned"))  # pinned stay first
    total=len(items)
    if limit>0: items=items[offset:offset+limit]
    return {"items":items,"total":total}

@app.get("/api/disk")
def disk(req:Request):
    require_auth(req)
    u=shutil.disk_usage(DATA)
    with closing(db()) as c:
        today=datetime.now(timezone.utc).date()
        def since(days):
            d=(today.fromordinal(today.toordinal()-days)).isoformat()
            return c.execute("SELECT COALESCE(SUM(size),0) FROM nodes WHERE trashed=0 AND is_dir=0 AND substr(created_at,1,10)>=?",(d,)).fetchone()[0]
        trend30,trend90=since(30),since(90)
        drive=c.execute("SELECT COALESCE(SUM(size),0) FROM nodes WHERE trashed=0 AND is_dir=0").fetchone()[0]
        trash=c.execute("SELECT COALESCE(SUM(size),0) FROM nodes WHERE trashed=1 AND is_dir=0").fetchone()[0]
    return {"total":u.total,"used":u.used,"free":u.free,"drive_bytes":drive,"trash_bytes":trash,
            "tmp_bytes":dir_size(TMP),"files_on_disk":dir_size(FILES),"trash_on_disk":dir_size(TRASH),
            "path":str(DATA)}

@app.get("/api/stats")
def stats(req:Request):
    require_auth(req)
    with closing(db()) as c:
        files=c.execute("SELECT COUNT(*) FROM nodes WHERE trashed=0 AND is_dir=0").fetchone()[0]
        folders=c.execute("SELECT COUNT(*) FROM nodes WHERE trashed=0 AND is_dir=1").fetchone()[0]
        trash_n=c.execute("SELECT COUNT(*) FROM nodes WHERE trashed=1").fetchone()[0]
        recent=c.execute("""SELECT id,name,size,mime,created_at FROM nodes
                            WHERE trashed=0 AND is_dir=0 ORDER BY created_at DESC LIMIT 5""").fetchall()
        types={}
        for mime,size in c.execute("SELECT mime,SUM(size) FROM nodes WHERE trashed=0 AND is_dir=0 GROUP BY mime"):
            m=mime or ""
            cat="image" if m.startswith("image/") else "video" if m.startswith("video/") else \
                "audio" if m.startswith("audio/") else "document" if (m.startswith("text/") or "pdf" in m or "document" in m or "sheet" in m or "presentation" in m) else "other"
            types[cat]=types.get(cat,0)+(size or 0)
        trend=[]
        for i in range(6,-1,-1):
            day=(datetime.now(timezone.utc).date()).fromordinal(datetime.now(timezone.utc).date().toordinal()-i)
            row=c.execute("""SELECT COALESCE(SUM(size),0),COUNT(*) FROM nodes
                             WHERE trashed=0 AND is_dir=0 AND substr(created_at,1,10)=?""",(day.isoformat(),)).fetchone()
            trend.append({"date":day.isoformat(),"bytes":row[0],"count":row[1]})
        today=datetime.now(timezone.utc).date()
        def since(days):
            d=(today.fromordinal(today.toordinal()-days)).isoformat()
            return c.execute("SELECT COALESCE(SUM(size),0) FROM nodes WHERE trashed=0 AND is_dir=0 AND substr(created_at,1,10)>=?",(d,)).fetchone()[0]
        trend30,trend90=since(30),since(90)
        drive=c.execute("SELECT COALESCE(SUM(size),0) FROM nodes WHERE trashed=0 AND is_dir=0").fetchone()[0]
        trash_b=c.execute("SELECT COALESCE(SUM(size),0) FROM nodes WHERE trashed=1 AND is_dir=0").fetchone()[0]
    u=shutil.disk_usage(DATA)
    return {"total":u.total,"used":u.used,"free":u.free,"usage_pct":round(u.used/u.total*100,2),
            "drive_bytes":drive,"trash_bytes":trash_b,"tmp_bytes":dir_size(TMP),
            "file_count":files,"folder_count":folders,"trash_count":trash_n,
            "recent":[dict(r) for r in recent],"types":types,"trend7":trend,
            "warning":"critical" if u.free<5*1024**3 else "warn" if u.used/u.total>0.85 else None,
            "trend30_bytes":trend30,"trend90_bytes":trend90}
@app.post("/api/favorite")
async def favorite(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        row=get_node(c,body.get("id"))
        new=0 if row["favorite"] else 1
        c.execute("UPDATE nodes SET favorite=? WHERE id=?",(new,row["id"])); c.commit()
    return {"ok":True,"favorite":bool(new)}
@app.get("/api/detail/{nid}")
def detail(nid:str,req:Request):
    require_auth(req)
    with closing(db()) as c:
        row=get_node(c,nid); parts=[row["name"]]; pid=row["parent_id"]; guard=0
        while pid and guard<50:
            p=c.execute("SELECT name,parent_id FROM nodes WHERE id=?",(pid,)).fetchone()
            if not p: break
            parts.append(p[0]); pid=p[1]; guard+=1
    d=node_dict(row); d["path"]="/".join(reversed(parts)); return d
@app.get("/api/uploads")
def pending_uploads(req:Request):
    require_auth(req)
    with closing(db()) as c:
        rows=c.execute("SELECT * FROM uploads ORDER BY created_at DESC").fetchall()
    out=[]
    for r in rows:
        received=json.loads(r["received"])
        done=sum(min(r["chunk_size"],r["total_size"]-i*r["chunk_size"]) for i in received)
        out.append({"upload_id":r["id"],"filename":r["filename"],"total_size":r["total_size"],
                    "received_chunks":len(received),"total_chunks":r["total_chunks"],
                    "done_bytes":done,"created_at":r["created_at"],"parent_id":r["parent_id"]})
    return {"items":out}
def touch_access(nid):
    try:
        with closing(db()) as c:
            c.execute("UPDATE nodes SET last_accessed_at=? WHERE id=?",(now(),nid)); c.commit()
    except Exception: pass
@app.get("/api/logs")
def logs(req:Request,limit:int=100):
    require_auth(req)
    with closing(db()) as c:
        rows=c.execute("SELECT * FROM logs ORDER BY id DESC LIMIT ?",(min(limit,500),)).fetchall()
    return {"items":[dict(r) for r in rows]}

# ---------- CRUD ----------
@app.get("/api/folders/all")
def folders_all(req:Request):
    require_auth(req)
    with closing(db()) as c:
        rows=c.execute("SELECT id,parent_id,name FROM nodes WHERE is_dir=1 AND trashed=0").fetchall()
    by={r["id"]:r for r in rows}
    def path(r):
        parts=[r["name"]];pid=r["parent_id"]
        while pid and pid in by:
            parts.append(by[pid]["name"]);pid=by[pid]["parent_id"]
        return "/".join(reversed(parts))
    return {"items":[{"id":r["id"],"path":path(r)} for r in rows]}
@app.post("/api/folders")
async def create_folder(req:Request):
    require_csrf(req); body=await req.json(); name=clean_name(body.get("name"))
    with closing(db()) as c:
        pid=check_parent(c,body.get("parent_id")); name=unique_name(c,pid,name)
        nid=uuid.uuid4().hex
        c.execute("INSERT INTO nodes(id,parent_id,name,is_dir,storage_name,size,sha256,mime,trashed,trashed_at,created_at,modified_at) VALUES(?,?,?,?,NULL,0,NULL,NULL,0,NULL,?,?)",(nid,pid,name,1,now(),now())); c.commit()
    log("mkdir",name,req.client.host); return {"id":nid,"name":name}

@app.post("/api/rename")
async def rename(req:Request):
    require_csrf(req); body=await req.json(); name=clean_name(body.get("name"))
    with closing(db()) as c:
        row=get_node(c,body.get("id"))
        name=unique_name(c,row["parent_id"],name,exclude=row["id"])
        c.execute("UPDATE nodes SET name=?,modified_at=? WHERE id=?",(name,now(),row["id"])); c.commit()
    log("rename",f"{row['name']} -> {name}",req.client.host); return {"ok":True,"name":name}

@app.post("/api/move")
async def move(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        row=get_node(c,body.get("id"),trashed=0); pid=check_parent(c,body.get("parent_id"))
        if pid and pid in descendants(c,row["id"]): raise HTTPException(400,"不能移动到自身或子文件夹")
        name=unique_name(c,pid,row["name"],exclude=row["id"])
        c.execute("UPDATE nodes SET parent_id=?,name=?,modified_at=? WHERE id=?",(pid,name,now(),row["id"])); c.commit()
    log("move",row["name"],req.client.host); return {"ok":True,"name":name}

@app.post("/api/copy")
async def copy_node(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        row=get_node(c,body.get("id"),trashed=0); pid=check_parent(c,body.get("parent_id"))
        if pid and pid in descendants(c,row["id"]): raise HTTPException(400,"不能复制到自身或子文件夹")
        def clone(src,new_parent):
            name=unique_name(c,new_parent,src["name"]); nid=uuid.uuid4().hex; storage=None
            if not src["is_dir"]:
                storage=uuid.uuid4().hex
                shutil.copyfile(FILES/src["storage_name"],FILES/storage)
            c.execute("INSERT INTO nodes(id,parent_id,name,is_dir,storage_name,size,sha256,mime,trashed,trashed_at,created_at,modified_at) VALUES(?,?,?,?,?,?,?,?,0,NULL,?,?)",
                      (nid,new_parent,name,src["is_dir"],storage,src["size"],src["sha256"],src["mime"],now(),now()))
            if src["is_dir"]:
                for child in c.execute("SELECT * FROM nodes WHERE parent_id=? AND trashed=0",(src["id"],)).fetchall():
                    clone(child,nid)
            return nid
        nid=clone(row,pid); c.commit()
    log("copy",row["name"],req.client.host); return {"ok":True,"id":nid}

@app.post("/api/trash")
async def trash(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        row=get_node(c,body.get("id"),trashed=0); ids=descendants(c,row["id"])
        for nid in ids:
            r=get_node(c,nid)
            if not r["is_dir"] and r["storage_name"] and (FILES/r["storage_name"]).exists():
                shutil.move(str(FILES/r["storage_name"]),str(TRASH/r["storage_name"]))
            c.execute("UPDATE nodes SET trashed=1,trashed_at=? WHERE id=?",(now(),nid))
        c.commit()
    log("trash",row["name"],req.client.host); return {"ok":True}

@app.post("/api/restore")
async def restore(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        row=get_node(c,body.get("id"),trashed=1)
        pid=row["parent_id"]
        if pid:
            p=c.execute("SELECT trashed FROM nodes WHERE id=?",(pid,)).fetchone()
            if not p or p[0]: pid=None
        ids=descendants(c,row["id"])
        for nid in ids:
            r=get_node(c,nid)
            if not r["is_dir"] and r["storage_name"] and (TRASH/r["storage_name"]).exists():
                shutil.move(str(TRASH/r["storage_name"]),str(FILES/r["storage_name"]))
            c.execute("UPDATE nodes SET trashed=0,trashed_at=NULL WHERE id=?",(nid,))
        name=unique_name(c,pid,row["name"],exclude=row["id"])
        c.execute("UPDATE nodes SET parent_id=?,name=? WHERE id=?",(pid,name,row["id"])); c.commit()
    log("restore",row["name"],req.client.host); return {"ok":True,"name":name}

@app.post("/api/purge")
async def purge(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        if body.get("all"):
            rows=c.execute("SELECT * FROM nodes WHERE trashed=1").fetchall()
        else:
            row=get_node(c,body.get("id"),trashed=1)
            rows=[get_node(c,i) for i in descendants(c,row["id"])]
        for r in rows:
            if not r["is_dir"] and r["storage_name"]:
                p=TRASH/r["storage_name"]
                if p.exists(): p.unlink()
            c.execute("DELETE FROM nodes WHERE id=?",(r["id"],))
        c.commit()
    log("purge",f"{len(rows)} items",req.client.host); return {"ok":True,"deleted":len(rows)}

def file_path_for(row):
    if row["is_dir"]: raise HTTPException(400,"文件夹不能直接下载")
    base=TRASH if row["trashed"] else FILES
    p=(base/row["storage_name"]).resolve()
    if base.resolve() not in p.parents: raise HTTPException(403,"路径不合法")
    if not p.exists(): raise HTTPException(404,"文件数据丢失")
    return p
@app.get("/api/download/{nid}")
def download(nid:str,req:Request):
    require_auth(req)
    with closing(db()) as c: row=get_node(c,nid)
    touch_access(row["id"]); log("download",row["name"],req.client.host)
    return FileResponse(file_path_for(row),filename=row["name"],media_type=row["mime"] or "application/octet-stream")
def transcode_stream(path,kind):
    import subprocess
    from fastapi.responses import StreamingResponse
    if kind=="video":
        cmd=["ffmpeg","-v","error","-i",str(path),"-c:v","libx264","-preset","veryfast","-crf","23",
             "-c:a","aac","-b:a","128k","-movflags","frag_keyframe+empty_moov+default_base_moof",
             "-f","mp4","pipe:1"]
        media="video/mp4"
    else:
        cmd=["ffmpeg","-v","error","-i",str(path),"-vn","-c:a","libmp3lame","-b:a","192k","-f","mp3","pipe:1"]
        media="audio/mpeg"
    proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    def gen():
        try:
            while True:
                chunk=proc.stdout.read(65536)
                if not chunk: break
                yield chunk
        finally:
            try: proc.kill()
            except Exception: pass
    return StreamingResponse(gen(),media_type=media,
        headers={"Content-Disposition":"inline","X-Transcoded":"1"})


@app.post("/api/text/{nid}")
async def save_text(nid:str,req:Request):
    require_auth(req); require_csrf(req)
    body=await req.json(); content=body.get("content","")
    if len(content.encode())>5*1024*1024: raise HTTPException(413,"文本超过 5MB，不能在线编辑")
    with closing(db()) as c:
        row=get_node(c,nid)
        if row["is_dir"]: raise HTTPException(400,"文件夹不能编辑")
        path=file_path_for(row)
        try:
            ver=(c.execute("SELECT COALESCE(MAX(version),0) FROM file_versions WHERE node_id=?",(nid,)).fetchone()[0])+1
            vname=uuid.uuid4().hex
            shutil.copy2(path,FILES/vname)
            c.execute("INSERT INTO file_versions VALUES(?,?,?,?,?,?,?,?)",
                      (uuid.uuid4().hex,nid,ver,vname,row["size"],row["sha256"],now(),"在线编辑前自动备份"))
        except Exception:
            pass
        data=content.encode()
        tmp=path.with_suffix(".tmp-edit")
        tmp.write_bytes(data); tmp.replace(path)
        sha=hashlib.sha256(data).hexdigest()
        c.execute("UPDATE nodes SET size=?,sha256=?,modified_at=? WHERE id=?",(len(data),sha,now(),nid))
        c.commit()
    log("text_edit",row["name"],req.client.host)
    return {"ok":True,"size":len(data),"sha256":sha}


# ---------- offline download ----------
offline_jobs={}
def _offline_worker(job_id,url,parent_id,filename):
    import httpx, ipaddress, socket
    from urllib.parse import urlparse, unquote
    job=offline_jobs[job_id]
    try:
        host=urlparse(url).hostname or ""
        if host in ("localhost",) or host.endswith(".local"):
            raise ValueError("不允许下载内网地址")
        try:
            ip=ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise ValueError("不允许下载内网地址")
        except ValueError as e:
            if "内网" in str(e): raise
        tmp=TMP/f"offline-{job_id}"
        sha=hashlib.sha256(); done=0
        with httpx.stream("GET",url,follow_redirects=True,timeout=httpx.Timeout(30,read=120),
                          headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"}) as r:
            r.raise_for_status()
            job["total"]=int(r.headers.get("content-length") or 0)
            if not filename:
                cd=r.headers.get("content-disposition","")
                m=re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)',cd)
                filename=unquote(m.group(1)) if m else unquote(urlparse(str(r.url)).path.rsplit("/",1)[-1]) or "离线下载文件"
            job["name"]=clean_name(filename)
            with open(tmp,"wb") as f:
                for chunk in r.iter_bytes(1024*256):
                    if job.get("cancelled"): raise ValueError("已取消")
                    f.write(chunk); sha.update(chunk); done+=len(chunk); job["done"]=done
                    if done>20*1024**3: raise ValueError("文件超过 20GB")
        storage=uuid.uuid4().hex
        shutil.move(str(tmp),str(FILES/storage))
        mime=mimetypes.guess_type(job["name"])[0] or "application/octet-stream"
        with closing(db()) as c:
            c.execute("INSERT INTO nodes(id,parent_id,name,is_dir,storage_name,size,sha256,mime,trashed,created_at,modified_at) VALUES(?,?,?,?,?,?,?,?,0,?,?)",
                      (uuid.uuid4().hex,parent_id,job["name"],0,storage,done,sha.hexdigest(),mime,now(),now()))
            c.commit()
        job["status"]="done"; job["done"]=done
        log("offline_download",job["name"]); notify("offline","离线下载完成",job["name"])
    except Exception as e:
        job["status"]="err"; job["error"]=str(e)[:300]
        try: (TMP/f"offline-{job_id}").unlink(missing_ok=True)
        except Exception: pass


@app.post("/api/offline")
async def offline_start(req:Request):
    require_auth(req); require_csrf(req)
    body=await req.json(); url=(body.get("url") or "").strip()
    if not url.startswith(("http://","https://")): raise HTTPException(400,"只支持 http/https 链接")
    job_id=uuid.uuid4().hex[:12]
    offline_jobs[job_id]={"id":job_id,"url":url,"name":body.get("filename") or "","done":0,"total":0,"status":"run","error":""}
    threading.Thread(target=_offline_worker,args=(job_id,url,body.get("parent_id") or None,body.get("filename") or ""),daemon=True).start()
    return {"ok":True,"job_id":job_id}

@app.get("/api/offline")
def offline_list(req:Request):
    require_auth(req)
    return {"items":sorted(offline_jobs.values(),key=lambda j:j["id"],reverse=True)[:20]}

@app.post("/api/offline/cancel")
async def offline_cancel(req:Request):
    require_auth(req); require_csrf(req)
    body=await req.json(); job=offline_jobs.get(body.get("id") or "")
    if job: job["cancelled"]=True
    return {"ok":True}

@app.get("/api/office/{nid}")
def office_preview(nid:str,req:Request):
    require_auth(req)
    with closing(db()) as c: row=get_node(c,nid)
    if row["is_dir"]: raise HTTPException(400,"文件夹不能预览")
    touch_access(row["id"])
    ext=row["name"].rsplit(".",1)[-1].lower() if "." in row["name"] else ""
    path=file_path_for(row)
    import html as _h
    parts=[]
    try:
        if ext=="docx":
            import docx
            d=docx.Document(open(path,"rb"))
            for para in d.paragraphs:
                t=para.text.strip()
                if not t: continue
                style=(para.style.name or "") if para.style else ""
                if style.startswith("Heading"):
                    lvl=style[-1] if style[-1].isdigit() else "2"
                    parts.append(f"<h{lvl}>{_h.escape(t)}</h{lvl}>")
                else:
                    parts.append(f"<p>{_h.escape(t)}</p>")
            for tb in d.tables:
                parts.append("<table border=1 cellspacing=0 cellpadding=6 style='border-collapse:collapse'>")
                for r in tb.rows:
                    parts.append("<tr>"+"".join(f"<td>{_h.escape(c.text)}</td>" for c in r.cells)+"</tr>")
                parts.append("</table>")
        elif ext in ("xlsx","xlsm"):
            import openpyxl
            wb=openpyxl.load_workbook(open(path,"rb"),read_only=True,data_only=True)
            for ws in wb.worksheets:
                parts.append(f"<h3>{_h.escape(ws.title)}</h3>")
                parts.append("<table border=1 cellspacing=0 cellpadding=6 style='border-collapse:collapse'>")
                for i,r in enumerate(ws.iter_rows(values_only=True)):
                    if i>=500: parts.append("<tr><td>…（仅显示前500行）</td></tr>"); break
                    parts.append("<tr>"+"".join(f"<td>{_h.escape('' if v is None else str(v))}</td>" for v in r)+"</tr>")
                parts.append("</table>")
        elif ext=="pptx":
            import pptx
            prs=pptx.Presentation(open(path,"rb"))
            for i,slide in enumerate(prs.slides,1):
                parts.append(f"<h3>第 {i} 页</h3>")
                for shape in slide.shapes:
                    if shape.has_text_frame and shape.text.strip():
                        parts.append(f"<p>{_h.escape(shape.text.strip())}</p>")
        else:
            raise HTTPException(400,"不支持的 Office 格式")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400,f"解析失败：{e}")
    body="".join(parts) or "<p>（无可显示文本）</p>"
    page=f"<!doctype html><meta charset=utf-8><body style='font-family:sans-serif;line-height:1.7;padding:20px;max-width:860px;margin:auto'>{body}</body>"
    return HTMLResponse(page,
                    headers={"X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'"})

@app.get("/api/preview/{nid}")
def preview(nid:str,req:Request):
    require_auth(req)
    with closing(db()) as c: row=get_node(c,nid)
    touch_access(row["id"])
    mime=row["mime"] or "application/octet-stream"
    ext=row["name"].rsplit(".",1)[-1].lower() if "." in row["name"] else ""
    text_exts={"txt","md","markdown","json","json5","jsonc","xml","yml","yaml","toml","ini","cfg","conf","log","csv","tsv","py","js","mjs","cjs","ts","jsx","tsx","html","htm","css","scss","less","java","c","h","cpp","hpp","cc","cs","go","rs","rb","php","sh","bash","zsh","ps1","bat","cmd","sql","vue","srt","vtt","ass","properties","env","gitignore","dockerfile","makefile","gradle","kt","swift","scala","pl","lua","r","m","mm","svelte","astro","plist","reg","diff","patch"}
    text_mimes={"application/json","application/xml","application/javascript","application/x-javascript","application/typescript","application/x-sh","application/x-python","application/x-yaml","application/yaml","application/toml","application/x-httpd-php"}
    video_exts={"mp4","mkv","avi","mov","wmv","flv","webm","m4v","mpg","mpeg","3gp","3g2","ts","m2ts","mts","rm","rmvb","vob","ogv","f4v","asf","divx","swf"}
    audio_exts={"mp3","flac","wav","ogg","oga","m4a","aac","wma","ape","opus","aif","aiff","mid","midi","amr","ac3","dts","mka","ra","wv","tta","dsf","dff"}
    native_video={"mp4","webm","m4v","mov"}
    native_audio={"mp3","wav","ogg","oga","m4a","aac","opus","flac"}
    if mime.startswith("image/") or mime=="application/pdf":
        return FileResponse(file_path_for(row),media_type=mime,headers={"Content-Disposition":"inline"})
    if ext in video_exts or mime.startswith("video/"):
        if ext in native_video:
            vm={"mp4":"video/mp4","webm":"video/webm","m4v":"video/mp4","mov":"video/quicktime"}[ext]
            return FileResponse(file_path_for(row),media_type=vm,headers={"Content-Disposition":"inline"})
        return transcode_stream(file_path_for(row),"video")
    if ext in audio_exts or mime.startswith("audio/"):
        if ext in native_audio:
            am={"mp3":"audio/mpeg","wav":"audio/wav","ogg":"audio/ogg","oga":"audio/ogg","m4a":"audio/mp4","aac":"audio/aac","opus":"audio/ogg","flac":"audio/flac"}[ext]
            return FileResponse(file_path_for(row),media_type=am,headers={"Content-Disposition":"inline"})
        return transcode_stream(file_path_for(row),"audio")
    if mime.startswith("text/") or mime in text_mimes or ext in text_exts or row["name"].lower() in ("dockerfile","makefile",".gitignore",".env"):
        return FileResponse(file_path_for(row),media_type="text/plain; charset=utf-8",
                            headers={"Content-Disposition":"inline","X-Content-Type-Options":"nosniff","Cache-Control":"no-store"})
    raise HTTPException(415,"该类型不支持预览")

# ---------- chunked upload ----------
@app.post("/api/upload/init")
async def upload_init(req:Request):
    require_csrf(req); body=await req.json()
    name=clean_name(body.get("filename")); total=int(body.get("total_size",-1))
    chunk=int(body.get("chunk_size",4*1024*1024)); sha=str(body.get("sha256","")).lower()
    if total<0 or total>MAX_UPLOAD: raise HTTPException(413,f"文件大小超出限制（上限 {MAX_UPLOAD} 字节）")
    if chunk<64*1024 or chunk>64*1024*1024: raise HTTPException(400,"分片大小不合法")
    if len(sha)!=64 or any(ch not in "0123456789abcdef" for ch in sha): raise HTTPException(400,"SHA-256 不合法")
    free=shutil.disk_usage(DATA).free
    if free < total + 64*1024*1024:
        raise HTTPException(507,f"磁盘空间不足：剩余 {free} 字节，需要 {total} 字节")
    with closing(db()) as c:
        pid=check_parent(c,body.get("parent_id"))
        # resume: same name+size+sha+parent unfinished upload
        old=c.execute("SELECT * FROM uploads WHERE filename=? AND total_size=? AND sha256=? AND parent_id IS ?",
                      (name,total,sha,pid)).fetchone() if pid is None else \
            c.execute("SELECT * FROM uploads WHERE filename=? AND total_size=? AND sha256=? AND parent_id=?",
                      (name,total,sha,pid)).fetchone()
        if old and (TMP/old["tmp_name"]).exists():
            return {"upload_id":old["id"],"received":json.loads(old["received"]),"resumed":True}
        uid=uuid.uuid4().hex; tmp_name=uid+".part"; total_chunks=max(1,(total+chunk-1)//chunk)
        (TMP/tmp_name).touch()
        c.execute("INSERT INTO uploads VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (uid,name,pid,total,chunk,total_chunks,"[]",sha,tmp_name,now())); c.commit()
    return {"upload_id":uid,"received":[],"resumed":False}

@app.get("/api/upload/{uid}")
def upload_status(uid:str,req:Request):
    require_auth(req)
    with closing(db()) as c:
        row=c.execute("SELECT * FROM uploads WHERE id=?",(uid,)).fetchone()
    if not row: raise HTTPException(404,"上传任务不存在")
    return {"received":json.loads(row["received"]),"total_chunks":row["total_chunks"]}

@app.put("/api/upload/{uid}/chunk/{idx}")
async def upload_chunk(uid:str,idx:int,req:Request):
    require_csrf(req)
    with closing(db()) as c:
        row=c.execute("SELECT * FROM uploads WHERE id=?",(uid,)).fetchone()
    if not row: raise HTTPException(404,"上传任务不存在")
    if idx<0 or idx>=row["total_chunks"]: raise HTTPException(400,"分片序号不合法")
    data=await req.body()
    expect=row["chunk_size"] if idx<row["total_chunks"]-1 else row["total_size"]-row["chunk_size"]*(row["total_chunks"]-1)
    if row["total_size"]==0: expect=0
    if len(data)!=expect: raise HTTPException(400,f"分片大小不符：期望 {expect}，收到 {len(data)}")
    if shutil.disk_usage(DATA).free < len(data)+16*1024*1024: raise HTTPException(507,"磁盘空间不足")
    p=TMP/row["tmp_name"]
    with open(p,"r+b") as f:
        f.seek(idx*row["chunk_size"]); f.write(data)
    with closing(db()) as c:
        cur=c.execute("SELECT received FROM uploads WHERE id=?",(uid,)).fetchone()
        received=sorted(set(json.loads(cur[0]))|{idx})
        c.execute("UPDATE uploads SET received=? WHERE id=?",(json.dumps(received),uid)); c.commit()
    if len(received)==row["total_chunks"]:
        try:
            done=finalize_upload(uid,req.client.host)
            return {"ok":True,"received_count":len(received),"total_chunks":row["total_chunks"],
                    "completed":True,"file":done}
        except HTTPException as e:
            return {"ok":True,"received_count":len(received),"total_chunks":row["total_chunks"],
                    "completed":False,"error":e.detail}
    return {"ok":True,"received_count":len(received),"total_chunks":row["total_chunks"]}

@app.post("/api/upload/{uid}/complete")
def upload_complete(uid:str,req:Request):
    require_csrf(req)
    return finalize_upload(uid,req.client.host)
def finalize_upload(uid,ip):
    with closing(db()) as c:
        row=c.execute("SELECT * FROM uploads WHERE id=?",(uid,)).fetchone()
    if not row: return {"ok":True,"already_done":True}
    received=json.loads(row["received"])
    if len(received)!=row["total_chunks"]: raise HTTPException(409,f"分片未传完：{len(received)}/{row['total_chunks']}")
    p=TMP/row["tmp_name"]
    if p.stat().st_size!=row["total_size"]: raise HTTPException(409,"文件大小校验失败")
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""): h.update(block)
    if not hmac.compare_digest(h.hexdigest(),row["sha256"]):
        raise HTTPException(422,"SHA-256 校验失败，文件已损坏，请重新上传")
    storage=uuid.uuid4().hex; shutil.move(str(p),str(FILES/storage))
    mime=mimetypes.guess_type(row["filename"])[0] or "application/octet-stream"
    with closing(db()) as c:
        name=unique_name(c,row["parent_id"],row["filename"]); nid=uuid.uuid4().hex
        c.execute("INSERT INTO nodes(id,parent_id,name,is_dir,storage_name,size,sha256,mime,trashed,trashed_at,created_at,modified_at) VALUES(?,?,?,?,?,?,?,?,0,NULL,?,?)",
                  (nid,row["parent_id"],name,0,storage,row["total_size"],row["sha256"],mime,now(),now()))
        c.execute("DELETE FROM uploads WHERE id=?",(uid,)); c.commit()
    log("upload",f"{name} ({row['total_size']}B)",ip); notify("upload","上传完成",name)
    return {"ok":True,"id":nid,"name":name,"sha256":row["sha256"]}

@app.delete("/api/upload/{uid}")
def upload_abort(uid:str,req:Request):
    require_csrf(req)
    with closing(db()) as c:
        row=c.execute("SELECT * FROM uploads WHERE id=?",(uid,)).fetchone()
        if row:
            p=TMP/row["tmp_name"]
            if p.exists(): p.unlink()
            c.execute("DELETE FROM uploads WHERE id=?",(uid,)); c.commit()
    return {"ok":True}

# ---------- direct links (share) + API token ----------
@app.post("/api/share")
async def create_share(req:Request):
    require_csrf(req); body=await req.json()
    days=body.get("expires_days"); max_dl=body.get("max_downloads")
    with closing(db()) as c:
        row=get_node(c,body.get("id"),trashed=0)
        token=secrets.token_urlsafe(32); sid=uuid.uuid4().hex
        expires=(time.time()+float(days)*86400) if days else None
        pw=body.get("password")
        pw_hash=hashlib.sha256(("share:"+pw).encode()).hexdigest() if pw else None
        c.execute("INSERT INTO shares(id,node_id,token_hash,expires_at,max_downloads,downloads,created_at,password_hash) VALUES(?,?,?,?,?,0,?,?)",
                  (sid,row["id"],hashlib.sha256(token.encode()).hexdigest(),expires,
                   int(max_dl) if max_dl else None,now(),pw_hash)); c.commit()
    log("share_create",row["name"],req.client.host)
    from urllib.parse import quote
    return {"id":sid,"url":f"/d/{token}/{quote(row['name'])}","expires_at":expires,"name":row["name"]}
@app.get("/api/shares")
def list_shares(req:Request):
    require_auth(req)
    with closing(db()) as c:
        rows=c.execute("""SELECT s.id,s.expires_at,s.max_downloads,s.downloads,s.created_at,n.name,
                          s.enabled,s.access_count,(s.password_hash IS NOT NULL) AS has_password
                          FROM shares s LEFT JOIN nodes n ON n.id=s.node_id ORDER BY s.created_at DESC""").fetchall()
    return {"items":[dict(r) for r in rows]}
@app.post("/api/share/revoke")
async def revoke_share(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        cur=c.execute("DELETE FROM shares WHERE id=?",(body.get("id"),)); c.commit()
    log("share_revoke",body.get("id"),req.client.host); return {"ok":True,"deleted":cur.rowcount}
def resolve_share(token):
    digest=hashlib.sha256(token.encode()).hexdigest()
    with closing(db()) as c:
        s=c.execute("SELECT * FROM shares WHERE token_hash=?",(digest,)).fetchone()
        if not s: raise HTTPException(404,"直链不存在或已撤销")
        if "enabled" in s.keys() and not s["enabled"]: raise HTTPException(403,"直链已暂停")
        c.execute("UPDATE shares SET access_count=access_count+1 WHERE id=?",(s["id"],)); c.commit()
        if s["expires_at"] and s["expires_at"]<time.time(): raise HTTPException(410,"直链已过期")
        if s["max_downloads"] and s["downloads"]>=s["max_downloads"]: raise HTTPException(410,"直链下载次数已用完")
        row=c.execute("SELECT * FROM nodes WHERE id=? AND trashed=0",(s["node_id"],)).fetchone()
        if not row: raise HTTPException(404,"文件不存在或已删除")
        return s,row
def share_password_ok(s,req,password=None):
    if not s["password_hash"]: return True
    cand=password or req.cookies.get("share_"+s["id"],"")
    return bool(cand) and hmac.compare_digest(
        hashlib.sha256(("share:"+cand).encode()).hexdigest(),s["password_hash"])
@app.get("/d/{token}")
@app.get("/d/{token}/{filename}")
def direct_download(token:str,req:Request,filename:str=""):
    token=token.split(".",1)[0] if "." in token and len(token.split(".",1)[0])>=40 else token
    s,row=resolve_share(token)
    if not share_password_ok(s,req):
        return HTMLResponse(f'''<!DOCTYPE html><html lang="zh-CN"><meta charset="utf-8">
        <body style="background:#0a0a0c;color:#ece7da;font-family:system-ui;display:grid;place-items:center;height:100vh">
        <form method="post" action="/d/{token}" style="border:1px solid rgba(212,175,55,.4);padding:32px;border-radius:16px">
        <h3>🔒 该分享需要密码</h3><input type="password" name="password" placeholder="分享密码"
        style="padding:10px;border-radius:8px;width:100%"><p><button style="padding:10px 22px;background:#d4af37;border:0;border-radius:8px;font-weight:700">确认下载</button></p></form></body></html>''')
    return serve_share(s,row,req)
@app.post("/d/{token}")
async def direct_download_pw(token:str,req:Request):
    form=await req.form(); s,row=resolve_share(token)
    if not share_password_ok(s,req,str(form.get("password",""))):
        raise HTTPException(403,"分享密码错误")
    resp=serve_share(s,row,req)
    resp.set_cookie("share_"+s["id"],str(form.get("password","")),max_age=3600,httponly=True,samesite="lax")
    return resp
def serve_share(s,row,req):
    with closing(db()) as c:
        c.execute("UPDATE shares SET downloads=downloads+1 WHERE id=?",(s["id"],)); c.commit()
    log("share_download",row["name"],req.client.host)
    if row["is_dir"]:
        import io,zipfile
        from fastapi.responses import StreamingResponse
        buf=io.BytesIO()
        with closing(db()) as c:
            ids=descendants(c,row["id"])
            with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as z:
                for nid in ids:
                    r=get_node(c,nid)
                    if not r["is_dir"] and not r["trashed"]:
                        z.write(FILES/r["storage_name"],r["name"])
        buf.seek(0)
        from urllib.parse import quote
        return StreamingResponse(buf,media_type="application/zip",headers={
            "Content-Disposition":f"attachment; filename*=UTF-8''{quote(row['name'])}.zip"})
    return FileResponse(file_path_for(row),filename=row["name"],
                        media_type=row["mime"] or "application/octet-stream")
@app.get("/s/{token}")
@app.get("/s/{token}/{filename}")
def direct_preview(token:str,req:Request,filename:str=""):
    token=token.split(".",1)[0] if "." in token and len(token.split(".",1)[0])>=40 else token
    s,row=resolve_share(token)
    touch_access(row["id"])
    mime=row["mime"] or "application/octet-stream"
    if not (mime.startswith(("image/","video/","audio/","text/")) or mime=="application/pdf"):
        return direct_download(token,req)
    log("share_preview",row["name"],req.client.host)
    return FileResponse(file_path_for(row),media_type=mime,headers={"Content-Disposition":"inline"})
@app.post("/api/token")
def create_api_token(req:Request):
    tok=require_auth(req)
    if tok=="api": raise HTTPException(403,"API 令牌不能生成新令牌，请登录后操作")
    require_csrf(req)
    token="mcd_"+secrets.token_urlsafe(32)
    with closing(db()) as c:
        c.execute("INSERT OR REPLACE INTO settings VALUES('api_token_hash',?)",
                  (hashlib.sha256(token.encode()).hexdigest(),)); c.commit()
    log("api_token_create","",req.client.host)
    return {"token":token,"note":"只显示这一次，旧令牌已失效"}
@app.post("/api/token/revoke")
def revoke_api_token(req:Request):
    require_csrf(req)
    with closing(db()) as c:
        c.execute("DELETE FROM settings WHERE key='api_token_hash'"); c.commit()
    log("api_token_revoke","",req.client.host); return {"ok":True}

# ---------- backup ----------
def do_backup():
    ts=datetime.now().strftime("%Y%m%d-%H%M%S"); dest=BACKUPS/f"drive-{ts}.db"
    with closing(db()) as src, closing(sqlite3.connect(dest)) as dst: src.backup(dst)
    backups=sorted(BACKUPS.glob("drive-*.db"))
    for old in backups[:-7]: old.unlink()
    log("backup",dest.name); notify("backup","数据库备份完成",dest.name); return dest
@app.post("/api/backup")
def backup(req:Request):
    require_csrf(req); dest=do_backup(); return {"ok":True,"file":dest.name,"size":dest.stat().st_size}
@app.get("/api/backups")
def backups(req:Request):
    require_auth(req)
    return {"items":[{"name":p.name,"size":p.stat().st_size,
            "modified":datetime.fromtimestamp(p.stat().st_mtime,timezone.utc).isoformat()}
            for p in sorted(BACKUPS.glob("drive-*.db"),reverse=True)]}

@app.get("/api/backup/download")
def backup_download(name:str,req:Request):
    require_auth(req)
    name=clean_name(name)
    src=(BACKUPS/name).resolve()
    if BACKUPS.resolve() not in src.parents or not src.is_file():
        raise HTTPException(404,"备份不存在")
    log("backup_download",name,req.client.host)
    return FileResponse(src,filename=name,media_type="application/octet-stream")

@app.post("/api/backup/restore")
async def backup_restore(req:Request):
    require_csrf(req); body=await req.json(); name=clean_name(body.get("name"))
    src=(BACKUPS/name).resolve()
    if BACKUPS.resolve() not in src.parents or not src.exists(): raise HTTPException(404,"备份不存在")
    do_backup()  # safety snapshot of current db first
    with closing(sqlite3.connect(src)) as s, closing(db()) as d: s.backup(d)
    init_db()
    # reconcile file locations with restored records
    with closing(db()) as c:
        for r in c.execute("SELECT * FROM nodes WHERE is_dir=0 AND storage_name IS NOT NULL").fetchall():
            want,other=(TRASH,FILES) if r["trashed"] else (FILES,TRASH)
            if not (want/r["storage_name"]).exists() and (other/r["storage_name"]).exists():
                shutil.move(str(other/r["storage_name"]),str(want/r["storage_name"]))
    log("backup_restore",name,req.client.host); return {"ok":True}

def backup_loop():
    while True:
        try:
            latest=max([p.stat().st_mtime for p in BACKUPS.glob("drive-*.db")],default=0)
            if time.time()-latest>86400: do_backup()
            # weekly full backup (keep latest 2)
            latest_full=max([p.stat().st_mtime for p in BACKUPS.glob("full-*.tar.gz")],default=0)
            if time.time()-latest_full>7*86400: do_full_backup()
            # trash auto purge after 30 days
            cutoff=(datetime.now(timezone.utc)-timedelta(days=30)).isoformat()
            with closing(db()) as c:
                rows=c.execute("SELECT id,storage_name,is_dir FROM nodes WHERE trashed=1 AND trashed_at IS NOT NULL AND trashed_at<?",(cutoff,)).fetchall()
                for r in rows:
                    if r["storage_name"]:
                        (TRASH/r["storage_name"]).unlink(missing_ok=True)
                    c.execute("DELETE FROM nodes WHERE id=?",(r["id"],))
                if rows:
                    c.commit(); log("trash_auto_purge",str(len(rows)))
                    notify("trash","回收站自动清理",f"已彻底删除 {len(rows)} 项（超过30天）")
        except Exception: pass
        time.sleep(3600)
threading.Thread(target=backup_loop,daemon=True).start()

# ---------- V3: AI proxy / notifications / monitor / security / backup / thumb ----------
import urllib.request, urllib.error
@app.get("/api/notifications")
def notifications(req:Request):
    require_auth(req)
    with closing(db()) as c:
        rows=c.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 50").fetchall()
        unread=c.execute("SELECT COUNT(*) FROM notifications WHERE is_read=0").fetchone()[0]
    return {"items":[dict(r) for r in rows],"unread":unread}
@app.post("/api/notifications/read")
def notifications_read(req:Request):
    require_csrf(req)
    with closing(db()) as c:
        c.execute("UPDATE notifications SET is_read=1"); c.commit()
    return {"ok":True}
def proc_stat():
    cpu=None
    try:
        vals=[int(x) for x in open("/proc/stat").readline().split()[1:]]
        total=sum(vals); idle=vals[3]+vals[4]
        cpu={"total":total,"idle":idle}
    except Exception: pass
    mem={}
    try:
        for line in open("/proc/meminfo"):
            k,v=line.split(":",1); mem[k]=int(v.strip().split()[0])*1024
    except Exception: pass
    net={"rx":0,"tx":0}
    try:
        for line in open("/proc/net/dev").readlines()[2:]:
            parts=line.split()
            if parts[0].strip(":")!="lo":
                net["rx"]+=int(parts[1]); net["tx"]+=int(parts[9])
    except Exception: pass
    return cpu,mem,net
@app.get("/api/monitor")
def monitor(req:Request):
    require_auth(req)
    cpu,mem,net=proc_stat(); time.sleep(0.3); cpu2,_,net2=proc_stat()
    cpu_pct=None
    if cpu and cpu2 and cpu2["total"]>cpu["total"]:
        cpu_pct=round((1-(cpu2["idle"]-cpu["idle"])/(cpu2["total"]-cpu["total"]))*100,1)
    u=shutil.disk_usage(DATA)
    def svc(url):
        try:
            with urllib.request.urlopen(url,timeout=3) as r: return r.status==200
        except Exception: return False
    with closing(db()) as c:
        errors=c.execute("SELECT ts,action,detail FROM logs WHERE action LIKE '%fail%' OR action LIKE '%error%' ORDER BY id DESC LIMIT 10").fetchall()
    return {"cpu_pct":cpu_pct,"mem_total":mem.get("MemTotal"),"mem_available":mem.get("MemAvailable"),
            "mem_used_pct":round((1-mem.get("MemAvailable",0)/mem["MemTotal"])*100,1) if mem.get("MemTotal") else None,
            "disk_total":u.total,"disk_free":u.free,"disk_used":u.used,
            "net_rx_bps":max(0,int((net2["rx"]-net["rx"])/0.3)),"net_tx_bps":max(0,int((net2["tx"]-net["tx"])/0.3)),
            "web_ok":True,
            "recent_errors":[dict(r) for r in errors],"time":now()}
@app.get("/api/security")
def security(req:Request):
    require_auth(req)
    with closing(db()) as c:
        fails=c.execute("SELECT COUNT(*) FROM login_attempts WHERE ok=0").fetchone()[0]
        last=c.execute("SELECT ts,action,detail,ip FROM logs WHERE action IN ('login_ok','login_fail','login_rate_limited') ORDER BY id DESC LIMIT 10").fetchall()
        has_token=bool(c.execute("SELECT 1 FROM settings WHERE key='api_token_hash'").fetchone())
        shares=c.execute("SELECT COUNT(*) FROM shares").fetchone()[0]
        audit=c.execute("SELECT ts,action,detail,ip FROM logs ORDER BY id DESC LIMIT 20").fetchall()
    return {"login_failures_10min_window":fails,"recent_logins":[dict(r) for r in last],
            "api_token_active":has_token,"active_shares":shares,
            "session_ttl_seconds":SESSION_TTL,"audit":[dict(r) for r in audit]}
@app.get("/api/settings")
def get_settings(req:Request):
    require_auth(req)
    with closing(db()) as c:
        rows=dict(c.execute("SELECT key,value FROM settings WHERE key LIKE 'ui_%'").fetchall())
    return {"warn_pct":float(rows.get("ui_warn_pct",85)),"critical_free_gb":float(rows.get("ui_critical_free_gb",5))}
@app.post("/api/settings")
async def set_settings(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        for k in ("warn_pct","critical_free_gb"):
            if k in body:
                c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)",("ui_"+k,str(float(body[k]))))
        c.commit()
    log("settings_update",str(body),req.client.host); return {"ok":True}
def do_full_backup():
    import tarfile
    ts=datetime.now().strftime("%Y%m%d-%H%M%S"); dest=BACKUPS/f"full-{ts}.tar.gz"
    do_backup()
    with tarfile.open(dest,"w:gz") as tar:
        for name in ("drive.db",):
            if (DATA/name).exists(): tar.add(DATA/name,arcname=f"data/{name}")
        for sub in ("files","trash"):
            tar.add(DATA/sub,arcname=f"data/{sub}")
        tar.add(BASE/".env",arcname="config/.env")
    os.chmod(dest,0o600)
    olds=sorted(BACKUPS.glob("full-*.tar.gz"))
    for o in olds[:-2]: o.unlink()
    log("full_backup",dest.name); notify("backup","完整备份完成",dest.name)
    return dest
@app.post("/api/backup/full")
def backup_full(req:Request):
    require_csrf(req)
    dest=do_full_backup()
    notify("backup","完整备份完成",dest.name); log("backup_full",dest.name,req.client.host)
    return {"ok":True,"file":dest.name,"size":dest.stat().st_size}
@app.get("/api/backup/list")
def backup_list(req:Request):
    require_auth(req)
    items=[]
    for p in sorted(BACKUPS.glob("*"),reverse=True):
        if p.is_file(): items.append({"name":p.name,"size":p.stat().st_size,
            "modified":datetime.fromtimestamp(p.stat().st_mtime,timezone.utc).isoformat()})
    return {"items":items,"path":str(BACKUPS),"retention":"数据库备份保留7份；完整备份手动/定时生成，建议保留最近3份"}
@app.post("/api/backup/verify")
async def backup_verify(req:Request):
    require_csrf(req); body=await req.json(); name=clean_name(body.get("name"))
    p=(BACKUPS/name).resolve()
    if BACKUPS.resolve() not in p.parents or not p.exists(): raise HTTPException(404,"备份不存在")
    if name.endswith(".tar.gz"):
        import tarfile
        with tarfile.open(p) as tar: members=tar.getnames()
        return {"ok":True,"members":len(members),"has_db":"data/drive.db" in members}
    with closing(sqlite3.connect(p)) as c:
        return {"ok":c.execute("PRAGMA integrity_check").fetchone()[0]=="ok"}
@app.get("/api/thumb/{nid}")
def thumb(nid:str,req:Request):
    require_auth(req)
    with closing(db()) as c: row=get_node(c,nid,trashed=0)
    cache=DATA/"thumbs"; cache.mkdir(exist_ok=True)
    out=cache/(row["id"]+".jpg")
    if not out.exists():
        mime=row["mime"] or ""
        try:
            if mime.startswith("image/"):
                from PIL import Image
                img=Image.open(FILES/row["storage_name"]).convert("RGB")
                img.thumbnail((320,320)); img.save(out,"JPEG",quality=80)
            elif row["name"].lower().endswith(".pdf"):
                import pymupdf
                doc=pymupdf.open(FILES/row["storage_name"])
                pix=doc[0].get_pixmap(matrix=pymupdf.Matrix(0.5,0.5))
                pix.save(out)
            else: raise HTTPException(415,"无缩略图")
        except HTTPException: raise
        except Exception as e: raise HTTPException(422,f"缩略图生成失败: {e}")
    return FileResponse(out,media_type="image/jpeg")
def cleanup_loop():
    while True:
        try:
            cutoff=time.time()-7*86400
            for p in TMP.iterdir():
                if p.is_file() and p.stat().st_mtime<cutoff: p.unlink()
        except Exception: pass
        time.sleep(86400)
threading.Thread(target=cleanup_loop,daemon=True).start()
# ---------- V3.1 migration (idempotent) ----------
def v31_migrate():
    with closing(db()) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS file_versions(
            id TEXT PRIMARY KEY,node_id TEXT,version INTEGER,storage_name TEXT,
            size INTEGER,sha256 TEXT,created_at TEXT,note TEXT)""")
        cols=[r[1] for r in c.execute("PRAGMA table_info(shares)")]
        if "enabled" not in cols: c.execute("ALTER TABLE shares ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
        if "access_count" not in cols: c.execute("ALTER TABLE shares ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0")
        c.execute("CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_id,trashed)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_nodes_sha ON nodes(sha256)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_versions_node ON file_versions(node_id,version)")
        c.commit()
v31_migrate()


# ---------- V3.1: versions / duplicates / pack / cleanup / share pause ----------
@app.get("/api/versions/{nid}")
def list_versions(nid:str,req:Request):
    require_auth(req)
    with closing(db()) as c:
        row=get_node(c,nid)
        vs=c.execute("SELECT id,version,size,sha256,created_at,note FROM file_versions WHERE node_id=? ORDER BY version DESC",(nid,)).fetchall()
    return {"items":[dict(v) for v in vs],"current":{"size":row["size"],"sha256":row["sha256"],"modified_at":row["modified_at"]}}
@app.post("/api/versions/{nid}/snapshot")
def snapshot_version(nid:str,req:Request):
    require_csrf(req)
    with closing(db()) as c:
        row=get_node(c,nid)
        if row["is_dir"]: raise HTTPException(400,"文件夹不能保存版本")
        ver=(c.execute("SELECT COALESCE(MAX(version),0) FROM file_versions WHERE node_id=?",(nid,)).fetchone()[0])+1
        storage=uuid.uuid4().hex
        shutil.copy2(file_path_for(row),FILES/storage)
        vid=uuid.uuid4().hex
        c.execute("INSERT INTO file_versions VALUES(?,?,?,?,?,?,?,?)",
                  (vid,nid,ver,storage,row["size"],row["sha256"],now(),"手动快照"))
        keep=int((c.execute("SELECT value FROM settings WHERE key='version_keep'").fetchone() or [10])[0])
        old=c.execute("SELECT id,storage_name FROM file_versions WHERE node_id=? ORDER BY version DESC LIMIT -1 OFFSET ?",(nid,keep)).fetchall()
        for o in old:
            (FILES/o["storage_name"]).unlink(missing_ok=True)
            c.execute("DELETE FROM file_versions WHERE id=?",(o["id"],))
        c.commit()
    log("version_snapshot",f"{row['name']} v{ver}",req.client.host)
    return {"ok":True,"version":ver}
@app.post("/api/versions/{vid}/restore")
def restore_version(vid:str,req:Request):
    require_csrf(req)
    with closing(db()) as c:
        v=c.execute("SELECT * FROM file_versions WHERE id=?",(vid,)).fetchone()
        if not v: raise HTTPException(404,"版本不存在")
        row=get_node(c,v["node_id"])
        # snapshot current first so restore is undoable
        ver=(c.execute("SELECT COALESCE(MAX(version),0) FROM file_versions WHERE node_id=?",(row["id"],)).fetchone()[0])+1
        storage=uuid.uuid4().hex; shutil.copy2(file_path_for(row),FILES/storage)
        c.execute("INSERT INTO file_versions VALUES(?,?,?,?,?,?,?,?)",
                  (uuid.uuid4().hex,row["id"],ver,storage,row["size"],row["sha256"],now(),"恢复前自动快照"))
        shutil.copy2(FILES/v["storage_name"],file_path_for(row))
        c.execute("UPDATE nodes SET size=?,sha256=?,modified_at=? WHERE id=?",(v["size"],v["sha256"],now(),row["id"]))
        c.commit()
    log("version_restore",f"{row['name']} <- v{v['version']}",req.client.host)
    return {"ok":True,"message":f"已恢复到 v{v['version']}，恢复前状态已存为 v{ver}"}
@app.get("/api/versions/{vid}/download")
def download_version(vid:str,req:Request):
    require_auth(req)
    with closing(db()) as c:
        v=c.execute("SELECT * FROM file_versions WHERE id=?",(vid,)).fetchone()
        if not v: raise HTTPException(404,"版本不存在")
        row=get_node(c,v["node_id"])
    return FileResponse(FILES/v["storage_name"],filename=f"{row['name']}.v{v['version']}")
@app.post("/api/versions/{vid}/delete")
def delete_version(vid:str,req:Request):
    require_csrf(req)
    with closing(db()) as c:
        v=c.execute("SELECT * FROM file_versions WHERE id=?",(vid,)).fetchone()
        if not v: raise HTTPException(404,"版本不存在")
        (FILES/v["storage_name"]).unlink(missing_ok=True)
        c.execute("DELETE FROM file_versions WHERE id=?",(vid,)); c.commit()
    log("version_delete",vid,req.client.host)
    return {"ok":True}
@app.get("/api/duplicates")
def duplicates(req:Request):
    require_auth(req)
    with closing(db()) as c:
        groups=c.execute("""SELECT sha256,COUNT(*) n,SUM(size) total FROM nodes
            WHERE trashed=0 AND is_dir=0 AND sha256 IS NOT NULL AND size>0
            GROUP BY sha256 HAVING n>1 ORDER BY total DESC""").fetchall()
        out=[]
        for g in groups:
            items=c.execute("SELECT id,name,parent_id,size,modified_at FROM nodes WHERE sha256=? AND trashed=0",(g["sha256"],)).fetchall()
            out.append({"sha256":g["sha256"],"count":g["n"],"size":items[0]["size"],
                        "releasable":g["total"]-items[0]["size"],
                        "items":[dict(i) for i in items]})
    return {"groups":out,"group_count":len(out),
            "releasable_total":sum(g["releasable"] for g in out)}
@app.post("/api/pack")
async def pack_download(req:Request):
    require_csrf(req); body=await req.json(); ids=body.get("ids") or []
    if not ids: raise HTTPException(400,"未选择文件")
    import zipfile,io
    from urllib.parse import quote
    from fastapi.responses import StreamingResponse
    with closing(db()) as c:
        rows=[get_node(c,i) for i in ids]
        def collect(row,prefix):
            if row["is_dir"]:
                kids=c.execute("SELECT * FROM nodes WHERE parent_id=? AND trashed=0",(row["id"],)).fetchall()
                for k in kids: yield from collect(k,prefix+row["name"]+"/")
            else: yield (prefix+row["name"],file_path_for(row))
        entries=[]
        for r in rows: entries.extend(collect(r,""))
    if not entries: raise HTTPException(400,"没有可打包的文件")
    def gen():
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as z:
            for arc,path in entries:
                arc=arc.replace("\\","/").lstrip("/")
                if ".." in arc.split("/"): continue
                z.write(path,arc)
        yield buf.getvalue()
    log("pack",f"{len(entries)} files",req.client.host)
    return StreamingResponse(gen(),media_type="application/zip",
        headers={"Content-Disposition":"attachment; filename*=UTF-8''"+quote("灵风AI云盘打包.zip")})
@app.post("/api/share/toggle")
async def share_toggle(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        row=c.execute("SELECT enabled FROM shares WHERE id=?",(body.get("id"),)).fetchone()
        if not row: raise HTTPException(404,"直链不存在")
        new=0 if row[0] else 1
        c.execute("UPDATE shares SET enabled=? WHERE id=?",(new,body.get("id"))); c.commit()
    log("share_toggle",f"{body.get('id')} -> {new}",req.client.host)
    return {"ok":True,"enabled":bool(new)}
@app.get("/api/cleanup/preview")
def cleanup_preview(req:Request):
    require_auth(req)
    cutoff=time.time()-7*86400
    tmp_files=[p for p in TMP.iterdir() if p.is_file()]
    old_tmp=[p for p in tmp_files if p.stat().st_mtime<cutoff]
    thumbs=list((DATA/"thumbs").glob("*")) if (DATA/"thumbs").exists() else []
    with closing(db()) as c:
        trash=c.execute("SELECT COUNT(*) n,COALESCE(SUM(size),0) s FROM nodes WHERE trashed=1").fetchone()
        vers=c.execute("SELECT COUNT(*) n,COALESCE(SUM(size),0) s FROM file_versions").fetchone()
        stale=c.execute("SELECT COUNT(*) FROM uploads WHERE created_at<?",
                        (datetime.fromtimestamp(cutoff,timezone.utc).isoformat(),)).fetchone()[0]
    return {"expired_tmp":{"count":len(old_tmp),"bytes":sum(p.stat().st_size for p in old_tmp)},
            "thumbs":{"count":len(thumbs),"bytes":sum(p.stat().st_size for p in thumbs if p.is_file())},
            "trash":{"count":trash["n"],"bytes":trash["s"]},
            "versions":{"count":vers["n"],"bytes":vers["s"]},
            "stale_uploads":stale}
@app.post("/api/cleanup/run")
async def cleanup_run(req:Request):
    require_csrf(req); body=await req.json(); kinds=body.get("kinds") or []
    freed=0; cutoff=time.time()-7*86400
    if "expired_tmp" in kinds:
        for p in TMP.iterdir():
            if p.is_file() and p.stat().st_mtime<cutoff:
                freed+=p.stat().st_size; p.unlink(missing_ok=True)
        with closing(db()) as c:
            c.execute("DELETE FROM uploads WHERE created_at<?",
                      (datetime.fromtimestamp(cutoff,timezone.utc).isoformat(),)); c.commit()
    if "thumbs" in kinds:
        for p in (DATA/"thumbs").glob("*"):
            if p.is_file(): freed+=p.stat().st_size; p.unlink(missing_ok=True)
    log("cleanup",f"{kinds} freed={freed}",req.client.host)
    return {"ok":True,"freed_bytes":freed}
@app.post("/api/notifications/delete")
async def notif_delete(req:Request):
    require_csrf(req); body=await req.json()
    with closing(db()) as c:
        if body.get("all"): c.execute("DELETE FROM notifications")
        else: c.execute("DELETE FROM notifications WHERE id=?",(body.get("id"),))
        c.commit()
    return {"ok":True}
@app.get("/manifest.json")
def manifest():
    return {"name":"灵风AI云盘","short_name":"灵风AI云盘","start_url":"/","display":"standalone",
            "background_color":"#0a0a0c","theme_color":"#d4af37","icons":[]}
@app.get("/sw.js")
def service_worker():
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse("self.addEventListener('fetch',e=>{});",media_type="application/javascript",headers={"Cache-Control":"no-cache"})

@app.get("/avatar.webp")
def avatar_img():
    return FileResponse(BASE/"app"/"avatar.webp",media_type="image/webp")

@app.get("/",response_class=HTMLResponse)
def index():
    return HTMLResponse((BASE/"app"/"index.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-cache, no-store, must-revalidate"})

# ---------- V3.6: unzip / content search / QR / subtitle ----------
@app.post("/api/unzip")
async def unzip_file(req:Request):
    require_csrf(req); body=await req.json()
    import zipfile, tarfile
    with closing(db()) as c:
        row=get_node(c,body.get("id"),trashed=0)
        if row["is_dir"]: raise HTTPException(400,"文件夹不能解压")
        name=row["name"]; low=name.lower()
        if not low.endswith((".zip",".tar",".tar.gz",".tgz")):
            raise HTTPException(400,"只支持 zip/tar/tar.gz 在线解压")
        src=file_path_for(row)
        stem=re.sub(r"\.(zip|tar\.gz|tgz|tar)$","",name,flags=re.I) or "解压"
        folder_name=unique_name(c,row["parent_id"],stem)
        fid=str(uuid.uuid4()); ts=now()
        c.execute("INSERT INTO nodes(id,parent_id,name,is_dir,size,created_at,modified_at) VALUES(?,?,?,1,0,?,?)",
                  (fid,row["parent_id"],folder_name,ts,ts))
        dir_cache={"":fid}; count=0; total=0
        def ensure_dir(parts):
            key=""
            for part in parts:
                parent=dir_cache[key]; key=key+"/"+part if key else part
                if key not in dir_cache:
                    did=str(uuid.uuid4())
                    c.execute("INSERT INTO nodes(id,parent_id,name,is_dir,size,created_at,modified_at) VALUES(?,?,?,1,0,?,?)",
                              (did,parent,unique_name(c,parent,part),ts,ts))
                    dir_cache[key]=did
            return dir_cache[key]
        def add_file(parts,data):
            nonlocal count,total
            if count>=5000: raise HTTPException(400,"压缩包文件过多（>5000）")
            total+=len(data)
            if total>5*1024**3: raise HTTPException(400,"解压后超过 5GB")
            pid=ensure_dir(parts[:-1]); fname=unique_name(c,pid,parts[-1])
            nid=str(uuid.uuid4()); storage=nid
            (FILES/storage).write_bytes(data)
            c.execute("INSERT INTO nodes(id,parent_id,name,is_dir,storage_name,size,sha256,mime,created_at,modified_at) VALUES(?,?,?,0,?,?,?,?,?,?)",
                      (nid,pid,fname,storage,len(data),hashlib.sha256(data).hexdigest(),
                       mimetypes.guess_type(fname)[0],ts,ts))
            count+=1
        try:
            if low.endswith(".zip"):
                with zipfile.ZipFile(src) as z:
                    for info in z.infolist():
                        if info.is_dir(): continue
                        parts=[p for p in info.filename.replace("\\","/").split("/") if p not in ("",".","..")]
                        if not parts: continue
                        try: fname=info.filename.encode("cp437").decode("gbk")
                        except Exception: fname=info.filename
                        parts=[p for p in fname.replace("\\","/").split("/") if p not in ("",".","..")]
                        add_file(parts,z.read(info))
            else:
                with tarfile.open(src) as t:
                    for m in t.getmembers():
                        if not m.isfile(): continue
                        parts=[p for p in m.name.replace("\\","/").split("/") if p not in ("",".","..")]
                        if parts: add_file(parts,t.extractfile(m).read())
        except HTTPException:
            c.rollback(); raise
        except Exception as e:
            c.rollback(); raise HTTPException(400,f"解压失败：{e}")
        c.commit()
    log("unzip",f"{name} -> {folder_name} ({count})",req.client.host)
    return {"ok":True,"folder":folder_name,"files":count}

TEXT_SEARCH_EXT={".txt",".md",".py",".js",".ts",".json",".html",".css",".xml",".csv",".log",".ini",".yaml",".yml",".toml",".sh",".sql",".java",".c",".cpp",".go",".rs",".php",".srt",".vtt"}
@app.get("/api/search/content")
def search_content(req:Request,q:str=""):
    require_auth(req)
    q=q.strip()
    if len(q)<2: return {"items":[]}
    out=[]
    with closing(db()) as c:
        rows=c.execute("SELECT * FROM nodes WHERE trashed=0 AND is_dir=0 AND size<=2097152").fetchall()
    for r in rows:
        if os.path.splitext(r["name"])[1].lower() not in TEXT_SEARCH_EXT: continue
        try: text=file_path_for(r).read_text(encoding="utf-8",errors="ignore")
        except Exception: continue
        idx=text.lower().find(q.lower())
        if idx<0: continue
        snippet=text[max(0,idx-40):idx+80].replace("\n"," ")
        d=node_dict(r); d["snippet"]=snippet; out.append(d)
        if len(out)>=50: break
    return {"items":out}

@app.get("/api/qr")
def qr_code(req:Request,text:str=""):
    require_auth(req)
    if not text or len(text)>1000: raise HTTPException(400,"内容不合法")
    import qrcode, io
    img=qrcode.make(text)
    buf=io.BytesIO(); img.save(buf,format="PNG")
    from fastapi.responses import Response
    return Response(buf.getvalue(),media_type="image/png")

@app.get("/api/subtitle/{nid}")
def subtitle(req:Request,nid:str):
    require_auth(req)
    with closing(db()) as c:
        row=get_node(c,nid,trashed=0)
        stem=os.path.splitext(row["name"])[0]
        subs=c.execute("SELECT * FROM nodes WHERE trashed=0 AND is_dir=0 AND parent_id IS ?" if row["parent_id"] is None else
                       "SELECT * FROM nodes WHERE trashed=0 AND is_dir=0 AND parent_id=?",
                       (row["parent_id"],)).fetchall()
        cand=None
        for s in subs:
            sstem,sext=os.path.splitext(s["name"])
            if sext.lower() in (".vtt",".srt") and (sstem==stem or sstem.startswith(stem+".") or sstem.startswith(stem+"_")):
                cand=s
                if sext.lower()==".vtt": break
        if not cand: raise HTTPException(404,"无同名字幕")
        text=file_path_for(cand).read_text(encoding="utf-8",errors="ignore")
    if cand["name"].lower().endswith(".srt"):
        text="WEBVTT\n\n"+re.sub(r"(\d{2}:\d{2}:\d{2}),(\d{3})",r"\1.\2",text)
    from fastapi.responses import Response
    return Response(text,media_type="text/vtt; charset=utf-8")

@app.get("/api/pdf/{nid}/info")
def pdf_info(req:Request,nid:str):
    require_auth(req)
    with closing(db()) as c: row=get_node(c,nid,trashed=0)
    import fitz
    try:
        doc=fitz.open(file_path_for(row)); pages=doc.page_count; doc.close()
    except Exception as e: raise HTTPException(400,f"PDF 打开失败：{e}")
    return {"pages":pages}

@app.get("/api/pdf/{nid}/page/{page}")
def pdf_page(req:Request,nid:str,page:int):
    require_auth(req)
    with closing(db()) as c: row=get_node(c,nid,trashed=0)
    import fitz
    try:
        doc=fitz.open(file_path_for(row))
        if page<0 or page>=doc.page_count: raise HTTPException(404,"页码超出范围")
        pix=doc[page].get_pixmap(dpi=150); data=pix.tobytes("png"); doc.close()
    except HTTPException: raise
    except Exception as e: raise HTTPException(400,f"PDF 渲染失败：{e}")
    from fastapi.responses import Response
    return Response(data,media_type="image/png",headers={"Cache-Control":"private, max-age=3600"})

@app.get("/api/archive/{nid}")
def archive_list(req:Request,nid:str):
    require_auth(req)
    import zipfile, tarfile
    with closing(db()) as c: row=get_node(c,nid,trashed=0)
    low=row["name"].lower(); items=[]
    try:
        if low.endswith(".zip"):
            with zipfile.ZipFile(file_path_for(row)) as z:
                for i in z.infolist():
                    if i.is_dir(): continue
                    try: nm=i.filename.encode("cp437").decode("gbk")
                    except Exception: nm=i.filename
                    items.append({"path":i.filename,"name":nm,"size":i.file_size})
        elif low.endswith((".tar",".tar.gz",".tgz")):
            with tarfile.open(file_path_for(row)) as t:
                for m in t.getmembers():
                    if m.isfile(): items.append({"path":m.name,"name":m.name,"size":m.size})
        else: raise HTTPException(400,"不是支持的压缩包")
    except HTTPException: raise
    except Exception as e: raise HTTPException(400,f"压缩包打开失败：{e}")
    return {"items":items[:2000],"total":len(items)}

@app.get("/api/archive/{nid}/file")
def archive_file(req:Request,nid:str,path:str="",dl:int=0):
    require_auth(req)
    import zipfile, tarfile
    with closing(db()) as c: row=get_node(c,nid,trashed=0)
    low=row["name"].lower(); data=None
    try:
        if low.endswith(".zip"):
            with zipfile.ZipFile(file_path_for(row)) as z: data=z.read(path)
        elif low.endswith((".tar",".tar.gz",".tgz")):
            with tarfile.open(file_path_for(row)) as t: data=t.extractfile(path).read()
    except Exception: raise HTTPException(404,"包内文件不存在")
    if data is None: raise HTTPException(404,"包内文件不存在")
    if len(data)>100*1024*1024: raise HTTPException(413,"包内文件过大，请解压后查看")
    from fastapi.responses import Response
    from urllib.parse import quote
    fname=path.replace("\\","/").rsplit("/",1)[-1]
    mime=mimetypes.guess_type(fname)[0] or "application/octet-stream"
    if fname.lower().endswith((".txt",".md",".py",".js",".json",".html",".css",".xml",".csv",".log",".ini",".yaml",".yml",".toml",".sh",".sql",".srt",".vtt")):
        mime="text/plain; charset=utf-8"
    disp="attachment" if dl else "inline"
    return Response(data,media_type=mime,headers={
        "Content-Disposition":f"{disp}; filename*=UTF-8''{quote(fname)}",
        "X-Content-Type-Options":"nosniff"})

@app.post("/api/pin")
async def pin(req:Request):
    require_auth(req); require_csrf(req)
    body=await req.json()
    with closing(db()) as c:
        row=get_node(c,body.get("id",""))
        new=0 if row["pinned"] else 1
        c.execute("UPDATE nodes SET pinned=? WHERE id=?",(new,row["id"])); c.commit()
    return {"ok":True,"pinned":bool(new)}
