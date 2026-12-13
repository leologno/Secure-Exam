
import os, json, time, secrets, hashlib, base64, io, math
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "instance")
USERS = os.path.join(DATA, "users.json")
PAPERS = os.path.join(DATA, "papers")
os.makedirs(PAPERS, exist_ok=True)
os.makedirs(DATA, exist_ok=True)
app = Flask(__name__)
@app.template_filter("timestamp")
def timestamp_filter(value):
    return time.strftime("%d %b %Y, %H:%M", time.localtime(float(value)))
app.secret_key = os.environ.get("SECUREEXAM_SECRET", "demo-only-change-this-secret")
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

def load_users():
    if not os.path.exists(USERS): return {}
    with open(USERS, encoding="utf-8") as f: return json.load(f)
def save_users(data):
    tmp = USERS + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(data, f, indent=2)
    os.replace(tmp, USERS)
def save_json(path, obj):
    with open(path, "w", encoding="utf-8") as f: json.dump(obj, f, indent=2)
def read_json(path):
    with open(path, encoding="utf-8") as f: return json.load(f)

def is_probable_prime(n, rounds=24):
    if n < 2: return False
    small = [2,3,5,7,11,13,17,19,23,29,31,37]
    for p in small:
        if n == p: return True
        if n % p == 0: return False
    d, s = n-1, 0
    while d % 2 == 0: d //= 2; s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n-3)+2
        x = pow(a,d,n)
        if x in (1,n-1): continue
        for __ in range(s-1):
            x = pow(x,2,n)
            if x == n-1: break
        else: return False
    return True

def generate_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits-1)) | 1
        if is_probable_prime(candidate): return candidate

def egcd(a,b):
    if b == 0: return (a,1,0)
    g,x,y = egcd(b,a%b)
    return g,y,x-(a//b)*y
def modinv(a,m):
    g,x,_ = egcd(a,m)
    if g != 1: raise ValueError("Modular inverse does not exist")
    return x % m

def rsa_generate(bits=2048):
    e = 65537
    while True:
        p, q = generate_prime(bits//2), generate_prime(bits//2)
        if p == q: continue
        phi = (p-1)*(q-1)
        if math.gcd(e,phi) == 1: break
    n = p*q
    d = modinv(e,phi)
    return {"public":{"n":str(n),"e":e}, "private":{"p":str(p),"q":str(q),"d":str(d),"n":str(n),"e":e}}

def rsa_encrypt_int(m, pub):
    n,e = int(pub["n"]), int(pub["e"])
    if not 0 <= m < n: raise ValueError("Message block is too large for RSA modulus")
    return pow(m,e,n)
def rsa_decrypt_int(c, priv, use_crt=True):
    p,q,d = int(priv["p"]),int(priv["q"]),int(priv["d"])
    if not use_crt: return pow(c,d,p*q)
    dp,dq = d%(p-1),d%(q-1)
    qinv = modinv(q,p)
    m1,m2 = pow(c,dp,p),pow(c,dq,q)
    h = (qinv*(m1-m2))%p
    return m2+h*q

def rsa_bytes_encrypt(data, pub):
    n = int(pub["n"])
    # 4-byte blocks allow the deliberately weak ~48-bit classroom key.
    block_size = 4 if n.bit_length() < 128 else 16
    blocks=[]
    for i in range(0,len(data),block_size):
        chunk=data[i:i+block_size]
        m=int.from_bytes(chunk,"big")
        blocks.append({"c":str(rsa_encrypt_int(m,pub)),"length":len(chunk)})
    return {"block_size":block_size,"blocks":blocks}
def rsa_bytes_decrypt(payload, priv):
    out=b""
    for item in payload["blocks"]:
        m=rsa_decrypt_int(int(item["c"]),priv,True)
        out += m.to_bytes(item["length"],"big")
    return out

def elgamal_generate(bits=256):
    # For signature correctness, g may be any non-zero group element;
    # using g=2 avoids an expensive factorization of p-1 during registration.
    p=generate_prime(bits)
    g=2
    while pow(g,2,p)==1: g+=1
    x=secrets.randbelow(p-2)+1
    y=pow(g,x,p)
    return {"public":{"p":str(p),"g":str(g),"y":str(y)},"private":{"x":str(x),"p":str(p),"g":str(g)}}
def elgamal_sign(digest_hex, private):
    p,g,x=int(private["p"]),int(private["g"]),int(private["x"])
    h=int(digest_hex,16)%(p-1)
    while True:
        k=secrets.randbelow(p-2)+1
        if math.gcd(k,p-1)==1: break
    r=pow(g,k,p)
    s=(modinv(k,p-1)*(h-x*r))%(p-1)
    return {"r":str(r),"s":str(s)}
def elgamal_verify(digest_hex, sig, public):
    p,g,y=int(public["p"]),int(public["g"]),int(public["y"])
    r,s=int(sig["r"]),int(sig["s"])
    if not (0<r<p and 0<=s<p-1): return False
    h=int(digest_hex,16)%(p-1)
    return (pow(y,r,p)*pow(r,s,p))%p == pow(g,h,p)

def current_user():
    if "user" not in session: return None
    return load_users().get(session["user"])
def login_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        if not current_user(): return redirect(url_for("login"))
        return fn(*a,**kw)
    return wrapped
def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapped(*a,**kw):
            if current_user()["role"] not in roles: abort(403)
            return fn(*a,**kw)
        return wrapped
    return deco
def paper_path(pid): return os.path.join(PAPERS, pid+".json")
def all_papers():
    result=[]
    for name in os.listdir(PAPERS):
        if name.endswith(".json"):
            try: result.append(read_json(os.path.join(PAPERS,name)))
            except Exception: pass
    return sorted(result,key=lambda p:p["created"],reverse=True)
def paper_name(p): return p.get("filename","Untitled")

@app.context_processor
def inject():
    return {"me":current_user(),"year":time.strftime("%Y")}

@app.route("/")
def home():
    if current_user(): return redirect(url_for("dashboard"))
    return render_template("landing.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method=="POST":
        name=request.form.get("name","").strip()
        username=request.form.get("username","").strip().lower()
        password=request.form.get("password","")
        role_choice=request.form.get("role","")
        weak_controller = role_choice == "Test Controller (weak 48-bit)"
        role = "Exam Controller" if weak_controller else role_choice
        if not name or len(username)<3 or len(password)<6 or role not in ("Teacher","Exam Controller","Attacker"):
            flash("Enter valid details. Password must contain at least 6 characters.","error")
        else:
            users=load_users()
            if username in users: flash("That username is already registered.","error")
            else:
                flash("Generating RSA keys with Miller–Rabin. This may take a few seconds.","info")
                rsa=rsa_generate(48 if weak_controller else 2048)
                record={"name":name,"username":username,"password_hash":hashlib.sha256(password.encode()).hexdigest(),
                        "role":role,"key_bits":int(rsa["public"]["n"]).bit_length(),"weak_test_key":weak_controller,
                        "rsa_public":rsa["public"],"rsa_private":rsa["private"],"created":time.time()}
                if role=="Teacher":
                    eg=elgamal_generate(256); record["elgamal_public"]=eg["public"]; record["elgamal_private"]=eg["private"]
                users[username]=record; save_users(users)
                session["user"]=username
                flash("Account created. RSA keys generated"+(" and ElGamal signing keys generated." if role=="Teacher" else "."),"success")
                return redirect(url_for("dashboard"))
    return render_template("auth.html",mode="register")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        u=request.form.get("username","").strip().lower()
        p=request.form.get("password","")
        user=load_users().get(u)
        if user and secrets.compare_digest(user["password_hash"],hashlib.sha256(p.encode()).hexdigest()):
            session.clear(); session["user"]=u
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password.","error")
    return render_template("auth.html",mode="login")
@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    user=current_user()
    papers=all_papers()
    if user["role"]=="Teacher":
        papers=[p for p in papers if p["sender"]==user["username"]]
    elif user["role"]=="Exam Controller":
        papers=[p for p in papers if p["receiver"]==user["username"]]
    return render_template("dashboard.html",papers=papers,users=load_users())

@app.route("/upload",methods=["POST"])
@role_required("Teacher")
def upload():
    f=request.files.get("paper"); receiver=request.form.get("receiver")
    users=load_users(); sender=current_user()
    if not f or not f.filename or receiver not in users or users[receiver]["role"]!="Exam Controller":
        flash("Choose a file and a valid Exam Controller.","error"); return redirect(url_for("dashboard"))
    data=f.read()
    if not data: flash("The selected file is empty.","error"); return redirect(url_for("dashboard"))
    digest=hashlib.sha256(data).hexdigest()
    signature=elgamal_sign(digest,sender["elgamal_private"])
    aes_key=get_random_bytes(16); nonce=get_random_bytes(12)
    cipher=AES.new(aes_key,AES.MODE_GCM,nonce=nonce)
    encrypted,tag=cipher.encrypt_and_digest(data)
    encrypted_key=rsa_bytes_encrypt(aes_key,users[receiver]["rsa_public"])
    pid=secrets.token_hex(8)
    paper={"id":pid,"filename":os.path.basename(f.filename),"sender":sender["username"],"sender_name":sender["name"],
           "receiver":receiver,"created":time.time(),"ciphertext":base64.b64encode(encrypted).decode(),
           "nonce":base64.b64encode(nonce).decode(),"tag":base64.b64encode(tag).decode(),
           "encrypted_key":encrypted_key,"signature":signature,"hash":digest,
           "sender_elgamal_public":sender["elgamal_public"],"receiver_public":users[receiver]["rsa_public"],
           "bytes":len(data),"algorithm":"AES-128-GCM + RSA + ElGamal + SHA-256"}
    save_json(paper_path(pid),paper)
    flash("Paper encrypted and stored. The server record contains ciphertext and cryptographic metadata only.","success")
    return redirect(url_for("dashboard"))

@app.route("/paper/<pid>")
@login_required
def open_paper(pid):
    ppath=paper_path(pid)
    if not os.path.exists(ppath): abort(404)
    p=read_json(ppath); user=current_user()
    if user["role"]!="Exam Controller" or p["receiver"]!=user["username"]: abort(403)
    try:
        aes_key=rsa_bytes_decrypt(p["encrypted_key"],user["rsa_private"])
        cipher=AES.new(aes_key,AES.MODE_GCM,nonce=base64.b64decode(p["nonce"]))
        plain=cipher.decrypt_and_verify(base64.b64decode(p["ciphertext"]),base64.b64decode(p["tag"]))
        digest=hashlib.sha256(plain).hexdigest()
        hash_ok=secrets.compare_digest(digest,p["hash"])
        signature_ok=elgamal_verify(digest,p["signature"],p["sender_elgamal_public"])
        verified=hash_ok and signature_ok
        p["status"]="Verified" if verified else "Tampered"
        p["last_checked"]=time.time(); save_json(ppath,p)
        if not verified:
            flash("Integrity or signature check failed. The paper is blocked.","error")
            return redirect(url_for("dashboard"))
        return send_file(io.BytesIO(plain),download_name=paper_name(p),as_attachment=False)
    except Exception as e:
        flash("Decryption or authentication failed. The paper is treated as Tampered.","error")
        p["status"]="Tampered"; p["last_checked"]=time.time(); save_json(ppath,p)
        return redirect(url_for("dashboard"))

@app.route("/verify/<pid>")
@role_required("Exam Controller")
def verify(pid):
    ppath=paper_path(pid)
    if not os.path.exists(ppath): abort(404)
    p=read_json(ppath)
    if p["receiver"]!=current_user()["username"]: abort(403)
    try:
        key=rsa_bytes_decrypt(p["encrypted_key"],current_user()["rsa_private"])
        cipher=AES.new(key,AES.MODE_GCM,nonce=base64.b64decode(p["nonce"]))
        data=cipher.decrypt_and_verify(base64.b64decode(p["ciphertext"]),base64.b64decode(p["tag"]))
        h=hashlib.sha256(data).hexdigest()
        p["hash_ok"]=secrets.compare_digest(h,p["hash"])
        p["signature_ok"]=elgamal_verify(h,p["signature"],p["sender_elgamal_public"])
        p["status"]="Verified" if p["hash_ok"] and p["signature_ok"] else "Tampered"
        p["checked_at"]=time.time()
    except Exception:
        p["hash_ok"]=False; p["signature_ok"]=False; p["status"]="Tampered"
    save_json(ppath,p)
    flash("Verification result: "+p["status"],"success" if p["status"]=="Verified" else "error")
    return redirect(url_for("dashboard"))

@app.route("/attacker")
@role_required("Attacker")
def attacker():
    papers=all_papers()
    users=load_users()
    return render_template("attacker.html",papers=papers,users=users)

@app.route("/attack/<pid>",methods=["POST"])
@role_required("Attacker")
def attack(pid):
    ppath=paper_path(pid)
    if not os.path.exists(ppath): abort(404)
    p=read_json(ppath)
    users=load_users(); receiver=users.get(p["receiver"])
    if not receiver: abort(404)
    mode=request.form.get("mode","weak")
    if mode=="weak":
        # Factor the actual Test Controller modulus and recover this paper's AES key.
        n=int(receiver["rsa_public"]["n"]); e=int(receiver["rsa_public"]["e"])
        if n.bit_length()>64:
            result={"success":False,"mode":"Weak test key","bits":n.bit_length(),"seconds":0,
                    "message":"This paper was not sent to a weak Test Controller account. Register a Test Controller (weak 48-bit) and send it a paper."}
        else:
            start=time.perf_counter()
            factor=next((x for x in range(3,math.isqrt(n)+1,2) if n%x==0),None)
            if n%2==0: factor=2
            elapsed=time.perf_counter()-start
            if factor is None:
                result={"success":False,"mode":"Weak test key","bits":n.bit_length(),"seconds":round(elapsed,6),"message":"Factor not found."}
            else:
                qf=n//factor; ph=(factor-1)*(qf-1); recovered_d=modinv(e,ph)
                recovered=b""
                for item in p["encrypted_key"]["blocks"]:
                    m=pow(int(item["c"]),recovered_d,n)
                    recovered += m.to_bytes(item["length"],"big")
                c2=AES.new(recovered,AES.MODE_GCM,nonce=base64.b64decode(p["nonce"]))
                result={"success":True,"mode":"Actual Test Controller transmission","n":str(n),"bits":n.bit_length(),
                        "p":str(factor),"q":str(qf),"d":str(recovered_d),"aes":recovered.hex(),
                        "seconds":round(elapsed,6)}
                try:
                    plain=c2.decrypt_and_verify(base64.b64decode(p["ciphertext"]),base64.b64decode(p["tag"]))
                    result["paper"]=plain.decode(errors="replace")
                    result["note"]="The attacker recovered the AES key from the intercepted RSA blocks and decrypted the selected paper."
                except ValueError:
                    result["auth_failed"]=True
                    result["note"]="The RSA modulus was factored and the AES key was recovered, but AES-GCM rejected the ciphertext (MAC check failed). The stored paper was altered. That is what the Tamper action does; controller verification reports the same paper as Tampered."
    else:
        start=time.perf_counter(); n=int(receiver["rsa_public"]["n"])
        # Real 2048-bit factor attempt: bounded to the assignment's 60-second demonstration.
        limit=60.0; factor=None; candidate=3; deadline=start+limit
        while candidate<=math.isqrt(n) and time.perf_counter()<deadline:
            if n%candidate==0: factor=candidate; break
            candidate += 2
        elapsed=time.perf_counter()-start
        result={"success":False,"mode":"Real controller key","bits":n.bit_length(),"seconds":round(elapsed,2),
                "n":str(n),"message":"Not factored within 60 seconds." if factor is None else "Unexpected factor found.",
                "estimate":"The naive trial-division search space is approximately √n candidates (around 2^1024 for a 2048-bit modulus)."}
        if factor:
            result.update({"success":True,"p":str(factor),"q":str(n//factor)})
    return render_template("attack_result.html",result=result)

@app.route("/tamper/<pid>",methods=["POST"])
@role_required("Attacker")
def tamper(pid):
    ppath=paper_path(pid)
    if not os.path.exists(ppath): abort(404)
    p=read_json(ppath)
    # Controlled lab action: alter ciphertext in storage to demonstrate detection.
    raw=bytearray(base64.b64decode(p["ciphertext"]))
    if raw: raw[0]^=1
    p["ciphertext"]=base64.b64encode(bytes(raw)).decode()
    save_json(ppath,p)
    flash("Ciphertext modified for the tampering demonstration. Controller verification should now fail.","info")
    return redirect(url_for("attacker"))

@app.route("/health")
def health(): return {"status":"ok","application":"SecureExam"}
@app.errorhandler(403)
def forbidden(e): return render_template("error.html",code=403,message="You do not have permission to access this area."),403
@app.errorhandler(404)
def missing(e): return render_template("error.html",code=404,message="The requested resource could not be found."),404

if __name__=="__main__":
    app.run(debug=True)
