import hashlib, os, re, shutil, sys
import httpx
BASE="http://127.0.0.1:8770"
pw=re.search(r"密码: (\S+)",open(os.path.expanduser("~/workspace/muse-cloud-drive/LOGIN.txt")).read()).group(1)
results=[]
def check(name,cond,extra=""):
    results.append((name,bool(cond),extra)); print(("PASS " if cond else "FAIL ")+name,extra)
c=httpx.Client(base_url=BASE,timeout=60,trust_env=False)
check("health",c.get("/health").json()["status"]=="ok")
check("unauth rejected",c.get("/api/files").status_code==401)
check("wrong password",c.post("/api/login",json={"username":"admin","password":"wrong"}).status_code==401)
r=c.post("/api/login",json={"username":"admin","password":pw}); check("login",r.status_code==200)
csrf=r.json()["csrf"]; H={"X-CSRF-Token":csrf}
check("csrf enforced",c.post("/api/folders",json={"name":"x"}).status_code==403)
# folder + traversal
fid=c.post("/api/folders",json={"name":"测试文件夹"},headers=H).json()["id"]; check("mkdir",bool(fid))
check("path traversal name rejected",c.post("/api/folders",json={"name":"../evil"},headers=H).status_code==400)
# chunked upload 10MB with interrupt/resume
data=os.urandom(10*1024*1024+123); sha=hashlib.sha256(data).hexdigest(); CH=4*1024*1024
init=c.post("/api/upload/init",json={"filename":"big.bin","total_size":len(data),"chunk_size":CH,"sha256":sha,"parent_id":fid},headers=H).json()
uid=init["upload_id"]; total=(len(data)+CH-1)//CH
c.put(f"/api/upload/{uid}/chunk/0",content=data[:CH],headers=H)  # then "interrupt"
init2=c.post("/api/upload/init",json={"filename":"big.bin","total_size":len(data),"chunk_size":CH,"sha256":sha,"parent_id":fid},headers=H).json()
check("resume same upload",init2["upload_id"]==uid and init2["received"]==[0],str(init2))
check("complete before all chunks 409",c.post(f"/api/upload/{uid}/complete",json={},headers=H).status_code==409)
for i in range(1,total): c.put(f"/api/upload/{uid}/chunk/{i}",content=data[i*CH:(i+1)*CH],headers=H)
done=c.post(f"/api/upload/{uid}/complete",json={},headers=H).json()
check("upload complete+sha",done.get("sha256")==sha,str(done)); big_id=done["id"]
dl=c.get(f"/api/download/{big_id}").content
check("download identical",hashlib.sha256(dl).hexdigest()==sha)
# bad sha rejected
init3=c.post("/api/upload/init",json={"filename":"bad.bin","total_size":3,"chunk_size":65536,"sha256":"0"*64},headers=H).json()
c.put(f"/api/upload/{init3['upload_id']}/chunk/0",content=b"abc",headers=H)
check("bad sha 422",c.post(f"/api/upload/{init3['upload_id']}/complete",json={},headers=H).status_code==422)
c.delete(f"/api/upload/{init3['upload_id']}",headers=H)
# small files for preview types
def upload_small(name,content):
    s=hashlib.sha256(content).hexdigest()
    i=c.post("/api/upload/init",json={"filename":name,"total_size":len(content),"chunk_size":65536,"sha256":s},headers=H).json()
    c.put(f"/api/upload/{i['upload_id']}/chunk/0",content=content,headers=H)
    return c.post(f"/api/upload/{i['upload_id']}/complete",json={},headers=H).json()["id"]
png=bytes.fromhex("89504e470d0a1a0a")+os.urandom(100)
txt_id=upload_small("hello.txt","你好网盘".encode()); png_id=upload_small("pic.png",png)
pdf_id=upload_small("doc.pdf",b"%PDF-1.4 fake"); mp3_id=upload_small("song.mp3",b"ID3"+os.urandom(50))
mp4_id=upload_small("vid.mp4",os.urandom(200))
for name,nid,ct in [("preview text",txt_id,"text/plain"),("preview image",png_id,"image/png"),
                    ("preview pdf",pdf_id,"application/pdf"),("preview audio",mp3_id,"audio/mpeg"),
                    ("preview video",mp4_id,"video/mp4")]:
    r=c.get(f"/api/preview/{nid}"); check(name,r.status_code==200 and ct in r.headers.get("content-type",""),r.headers.get("content-type",""))
r=c.get(f"/api/preview/{big_id}"); check("preview unsupported 415",r.status_code==415)
# range request (video seek)
r=c.get(f"/api/download/{big_id}",headers={"Range":"bytes=0-99"})
check("range download",r.status_code==206 and len(r.content)==100,str(r.status_code))
# rename/move/copy/search/sort/filter
c.post("/api/rename",json={"id":txt_id,"name":"改名.txt"},headers=H)
items=c.get("/api/files",params={"q":"改名"}).json()["items"]; check("search+rename",len(items)==1)
c.post("/api/move",json={"id":txt_id,"parent_id":fid},headers=H)
items=c.get("/api/files",params={"parent_id":fid}).json()["items"]; check("move",any(i["id"]==txt_id for i in items))
cp=c.post("/api/copy",json={"id":txt_id,"parent_id":None},headers=H).json()
check("copy",bool(cp.get("id")) and c.get(f"/api/download/{cp['id']}").content=="你好网盘".encode())
check("move into own child rejected",c.post("/api/move",json={"id":fid,"parent_id":fid},headers=H).status_code==400)
items=c.get("/api/files",params={"kind":"image"}).json()["items"]; check("filter image",all(i["mime"].startswith("image/") for i in items) and len(items)>=1)
items=c.get("/api/files",params={"sort":"size","order":"desc"}).json()["items"]; check("sort size",len(items)>=1)
# trash/restore/purge
c.post("/api/trash",json={"id":png_id},headers=H)
t=c.get("/api/files",params={"trashed":1}).json()["items"]; check("trash list",any(i["id"]==png_id for i in t))
c.post("/api/restore",json={"id":png_id},headers=H)
check("restore",c.get(f"/api/download/{png_id}").status_code==200)
c.post("/api/trash",json={"id":png_id},headers=H); c.post("/api/purge",json={"id":png_id},headers=H)
check("purge gone",c.get(f"/api/download/{png_id}").status_code==404)
# disk accuracy
d=c.get("/api/disk").json(); u=shutil.disk_usage(os.path.expanduser("~/workspace/muse-cloud-drive/data"))
check("disk total real",d["total"]==u.total,f'{d["total"]} vs {u.total}')
check("disk free approx",abs(d["free"]-u.free)<50*1024*1024)
check("drive bytes counted",d["drive_bytes"]>=len(data),str(d["drive_bytes"]))
# oversize / space guard (declare huge > limit)
check("oversize 413",c.post("/api/upload/init",json={"filename":"huge.bin","total_size":10**15,"chunk_size":CH,"sha256":"0"*64},headers=H).status_code==413)
# backup + restore
b=c.post("/api/backup",json={},headers=H).json(); check("backup",b.get("ok"),str(b))
lst=c.get("/api/backups").json()["items"]; check("backup listed",any(i["name"]==b["file"] for i in lst))
# delete a file, restore db from backup taken before deletion -> record returns (data file still in trash dir? use txt copy)
victim=cp["id"]; b2=c.post("/api/backup",json={},headers=H).json()
c.post("/api/trash",json={"id":victim},headers=H)
rr=c.post("/api/backup/restore",json={"name":b2["file"]},headers=H)
check("backup restore",rr.status_code==200,rr.text[:100])
items=c.get("/api/files",params={"q":"改名"}).json()["items"]; check("restored record visible",len(items)>=1,str(len(items)))
logs=c.get("/api/logs").json()["items"]; check("logs recorded",any(l["action"]=="upload" for l in logs))
# logout
check("logout",c.post("/api/logout",json={},headers=H).status_code==200)
check("after logout 401",c.get("/api/files").status_code==401)
fails=[r for r in results if not r[1]]
print(f"\n{len(results)-len(fails)}/{len(results)} PASS")
sys.exit(1 if fails else 0)
