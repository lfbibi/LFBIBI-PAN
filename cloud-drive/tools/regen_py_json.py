#!/usr/bin/env python3
"""Regenerate 灵风PY.json from PY folder; reuse stored direct links."""
import sqlite3, json, hashlib, secrets, pathlib, datetime
BASE = pathlib.Path(__file__).resolve().parent.parent
DB = BASE/"data/drive.db"; FILES = BASE/"data/files"
MAP = BASE/"data/py_links.json"
c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
py = c.execute("SELECT id FROM nodes WHERE name='PY' AND is_dir=1 AND trashed=0").fetchone()
if not py: raise SystemExit("PY folder not found")
rows = c.execute("SELECT id,name FROM nodes WHERE parent_id=? AND is_dir=0 AND trashed=0 AND lower(name) LIKE '%.py' ORDER BY name",(py["id"],)).fetchall()
links = json.loads(MAP.read_text()) if MAP.exists() else {}
now = datetime.datetime.now(datetime.timezone.utc).isoformat()
sites=[]; new=0
for r in rows:
    url = links.get(r["id"])
    if not url:
        token = secrets.token_urlsafe(32)
        th = hashlib.sha256(token.encode()).hexdigest()
        import uuid
        c.execute("INSERT INTO shares(id,node_id,token_hash,expires_at,max_downloads,downloads,created_at,enabled,access_count) VALUES(?,?,?,?,0,0,?,1,0)",
                  (uuid.uuid4().hex, r["id"], th, None, now))
        from urllib.parse import quote
        import os
        base=os.environ.get("DRIVE_DOMAIN","https://drive.example.com")
        url = f"{base}/d/{token}/{quote(r['name'])}"
        links[r["id"]] = url; new += 1
    name = r["name"][:-3]
    sites.append({"key":name,"name":name,"type":3,"api":url,"searchable":1,"quickSearch":1,"filterable":1})
links = {r["id"]:links[r["id"]] for r in rows}
MAP.write_text(json.dumps(links)); MAP.chmod(0o600)
config = {"sites":sites}
data = json.dumps(config,ensure_ascii=False,indent=1).encode()
cfg = c.execute("SELECT id,storage_name FROM nodes WHERE name='灵风PY.json' AND trashed=0").fetchone()
if cfg:
    (FILES/cfg["storage_name"]).write_bytes(data)
    c.execute("UPDATE nodes SET size=?,sha256=?,modified_at=? WHERE id=?",
              (len(data),hashlib.sha256(data).hexdigest(),now,cfg["id"]))
c.commit()
print(f"sites={len(sites)} new_links={new} bytes={len(data)}")
