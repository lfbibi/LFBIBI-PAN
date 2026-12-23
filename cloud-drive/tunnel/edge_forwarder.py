#!/usr/bin/env python3
"""Forward cloudflared edge TCP through the VM egress HTTP proxy (CONNECT).
VM direct egress is intercepted (fake-IP DNS, UDP blocked, TLS EOF);
the egress proxy allows CONNECT to *.v2.argotunnel.com:7844.
TLS remains end-to-end between cloudflared and Cloudflare edge."""
import socket, threading, itertools, sys
PROXY=("hatch-egress-proxy",3128)
TARGETS=[("region1.v2.argotunnel.com",7844),("region2.v2.argotunnel.com",7844)]
counter=itertools.count()
def splice(a,b):
    try:
        while True:
            data=a.recv(65536)
            if not data: break
            b.sendall(data)
    except OSError: pass
    finally:
        for s in (a,b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
def handle(client):
    host,port=TARGETS[next(counter)%len(TARGETS)]
    try:
        upstream=socket.create_connection(PROXY,timeout=15)
        upstream.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: Keep-Alive\r\n\r\n".encode())
        resp=b""
        while b"\r\n\r\n" not in resp:
            chunk=upstream.recv(4096)
            if not chunk: raise OSError("proxy closed")
            resp+=chunk
        if b" 200 " not in resp.split(b"\r\n",1)[0]:
            raise OSError("CONNECT refused: "+resp[:120].decode(errors="replace"))
        upstream.settimeout(None); client.settimeout(None)
        threading.Thread(target=splice,args=(client,upstream),daemon=True).start()
        splice(upstream,client)
    except Exception as e:
        print("forward error:",e,file=sys.stderr,flush=True)
        try: client.close()
        except OSError: pass
def main():
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(("127.0.0.1",17844)); srv.listen(64)
    print("edge forwarder on 127.0.0.1:17844",flush=True)
    while True:
        client,_=srv.accept()
        threading.Thread(target=handle,args=(client,),daemon=True).start()
if __name__=="__main__": main()
