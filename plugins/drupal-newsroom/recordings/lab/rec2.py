# rec2.py <outdir> <listfile>: replays the list against nginx on 127.0.0.1:8089, one raw
# request per connection (Connection: close), and saves NNN-name.http (### REQUEST / ### RESPONSE).
# List lines: name<TAB>method<TAB>target[<TAB>header|header...[<TAB>body]]. {COOKIE} is the
# session cookie the last 303 set; {FBID} the form_build_id of the last page with one, {FTOK} its
# form_token.
import socket, sys, os, re
out, lst = sys.argv[1:3]
os.makedirs(out, exist_ok=True)
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
st = {"COOKIE": "", "FBID": "", "FTOK": ""}
n = 0
for line in open(lst):
    line = line.rstrip("\n")
    if not line or line.startswith("#"):
        continue
    f = line.split("\t")
    name, method, target = f[0], f[1], f[2]
    hdrs = [h for h in (f[3].split("|") if len(f) > 3 and f[3] else [])]
    body = f[4] if len(f) > 4 else ""
    sub = lambda s: s.replace("{COOKIE}", st["COOKIE"]).replace("{FBID}", st["FBID"]).replace("{FTOK}", st["FTOK"])
    hdrs, body = [sub(h) for h in hdrs], sub(body)
    req = f"{method} {target} HTTP/1.1\r\nHost: newsroom.brindlewoodpay.example\r\nUser-Agent: {UA}\r\n"
    req += "".join(h + "\r\n" for h in hdrs)
    if method == "POST":
        req += f"Content-Length: {len(body.encode())}\r\n"
    req += "Connection: close\r\n\r\n" + body
    s = socket.create_connection(("127.0.0.1", 8089), timeout=60)
    s.sendall(req.encode())
    buf = b""
    while (c := s.recv(65536)):
        buf += c
    s.close()
    n += 1
    open(os.path.join(out, f"{n:03d}-{name}.http"), "wb").write(b"### REQUEST\r\n" + req.encode() + b"### RESPONSE\r\n" + buf)
    head, _, rest = buf.partition(b"\r\n\r\n")
    m = re.search(rb"Set-Cookie: (SESS[0-9a-f]+=[^;]+)", head)
    if m:
        st["COOKIE"] = m.group(1).decode()
    m = re.search(rb'name="form_build_id" value="([^"]+)"', rest)
    if m:
        st["FBID"] = m.group(1).decode()
    m = re.search(rb'name="form_token" value="([^"]+)"', rest)
    if m:
        st["FTOK"] = m.group(1).decode()
    print(f"{n:03d}-{name}: {head.split(b'\r\n',1)[0].decode()} ({len(buf)} bytes)")
