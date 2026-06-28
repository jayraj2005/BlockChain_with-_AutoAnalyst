import os, csv, json, io, urllib.request
from functools import wraps
from datetime import datetime

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, send_from_directory, abort, jsonify)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

import database as db

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
AVATAR_FOLDER = os.path.join(BASE_DIR, "static", "uploads", "avatars")

app = Flask(__name__)
app.secret_key = "change-this-secret-key-in-production"
app.config["UPLOAD_FOLDER"]         = UPLOAD_FOLDER
app.config["AVATAR_FOLDER"]         = AVATAR_FOLDER
app.config["MAX_CONTENT_LENGTH"]    = 25 * 1024 * 1024

os.makedirs(AVATAR_FOLDER, exist_ok=True)

if not os.path.exists(db.DB_PATH):
    db.init_db()
else:
    db.migrate_db()

SAMPLE_DATASETS = [
    {"id":"sample_iris",      "name":"Iris Flower Dataset",  "description":"Sepal/petal measurements for 3 species", "filename":"sample_iris.csv"},
    {"id":"sample_titanic",   "name":"Titanic Passenger Data","description":"Survival data with demographics",          "filename":"sample_titanic.csv"},
    {"id":"sample_stocks",    "name":"Stock Market Data",     "description":"Daily OHLCV data – Apple & Google",       "filename":"sample_stocks.csv"},
    {"id":"sample_ecommerce", "name":"E-Commerce Orders",     "description":"Orders across regions, categories, pricing","filename":"sample_ecommerce.csv"},
]

ALLOWED_AVATAR = {"png","jpg","jpeg","gif","webp"}

# ──────────────────────────────────────────────────────────────────────
# Decorators
# ──────────────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def w(*a,**k):
        if "user_id" not in session:
            flash("Please log in to continue.","warning")
            return redirect(url_for("login"))
        return f(*a,**k)
    return w

def admin_required(f):
    @wraps(f)
    def w(*a,**k):
        if "user_id" not in session:
            flash("Please log in to continue.","warning")
            return redirect(url_for("login"))
        if session.get("role")!="admin": abort(403)
        return f(*a,**k)
    return w

def user_required(f):
    @wraps(f)
    def w(*a,**k):
        if "user_id" not in session:
            flash("Please log in to continue.","warning")
            return redirect(url_for("login"))
        if session.get("role")!="user": abort(403)
        return f(*a,**k)
    return w

# ──────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────
def current_notifications():
    conn = db.get_db()
    rows = conn.execute(
        "SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 8",
        (session.get("user_id"),)).fetchall()
    unread = conn.execute(
        "SELECT COUNT(*) c FROM notifications WHERE user_id=? AND is_read=0",
        (session.get("user_id"),)).fetchone()["c"]
    conn.close()
    return rows, unread

def read_csv(filepath, maxrows=500):
    try:
        with open(filepath, newline="", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            headers = list(reader.fieldnames or [])
            rows = []
            for i, r in enumerate(reader):
                if i >= maxrows: break
                rows.append(dict(r))
        return headers, rows
    except Exception:
        return [], []

def load_dataset(ds_type, ds_id):
    """Return (headers, rows, name) for any dataset type."""
    if ds_type == "sample":
        s = next((x for x in SAMPLE_DATASETS if x["id"]==ds_id), None)
        if not s: return [], [], ""
        fp = os.path.join(UPLOAD_FOLDER, s["filename"])
        h, r = read_csv(fp)
        return h, r, s["name"]
    elif ds_type in ("admin","user_upload"):
        conn = db.get_db()
        ds = conn.execute("SELECT * FROM datasets WHERE id=?", (ds_id,)).fetchone()
        conn.close()
        if not ds: return [], [], ""
        fp = os.path.join(UPLOAD_FOLDER, ds["filepath"])
        h, r = read_csv(fp)
        return h, r, ds["name"]
    return [], [], ""

ACTIVE_PAGE_MAP = {
    "admin_datasets":"datasets","admin_requests":"requests",
    "admin_blockchain":"blockchain","admin_history":"history","admin_profile":"profile",
    "user_dataset_selection":"dataset_selection","user_dashboard":"dashboard",
    "user_chatbot":"chatbot","user_chatbot_session":"chatbot",
    "user_history":"history","user_my_requests":"my_requests",
    "user_profile":"profile","logout_page":"logout",
}

@app.context_processor
def inject_globals():
    notes, unread = ([], 0)
    if "user_id" in session:
        notes, unread = current_notifications()
    return dict(logged_in_name=session.get("name"),
                logged_in_role=session.get("role"),
                logged_in_avatar=session.get("avatar"),
                notifications=notes, unread_count=unread,
                active_page=ACTIVE_PAGE_MAP.get(request.endpoint,""))

# ──────────────────────────────────────────────────────────────────────
# Auth
# ──────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("admin_datasets") if session.get("role")=="admin" else url_for("user_dataset_selection"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        email = request.form.get("email","").strip().lower()
        pw    = request.form.get("password","")
        role  = request.form.get("role","")
        conn  = db.get_db()
        user  = conn.execute("SELECT * FROM users WHERE email=? AND role=?",(email,role)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"],pw):
            session.update(user_id=user["id"],name=user["name"],role=user["role"],
                           email=user["email"],avatar=user["avatar"])
            flash(f"Welcome back, {user['name']}!","success")
            if user["role"]=="admin":
                conn2=db.get_db()
                conn2.execute("UPDATE users SET last_login=current_login,current_login=datetime('now') WHERE id=?",(user["id"],))
                conn2.commit(); conn2.close()
                db.log_history(user["id"],user["name"],"Logged in")
                return redirect(url_for("admin_datasets"))
            return redirect(url_for("user_dataset_selection"))
        flash("Invalid email, password, or role selected.","danger")
    return render_template("login.html")

@app.route("/signup", methods=["GET","POST"])
def signup():
    if request.method=="POST":
        name=request.form.get("name","").strip()
        email=request.form.get("email","").strip().lower()
        pw=request.form.get("password","")
        confirm=request.form.get("confirm_password","")
        role=request.form.get("role","")
        if not all([name,email,pw,role]): flash("Please fill in all fields.","danger"); return redirect(url_for("signup"))
        if pw!=confirm: flash("Passwords do not match.","danger"); return redirect(url_for("signup"))
        if role not in ("admin","user"): flash("Select a valid role.","danger"); return redirect(url_for("signup"))
        conn=db.get_db()
        if conn.execute("SELECT id FROM users WHERE email=?",(email,)).fetchone():
            conn.close(); flash("Email already exists.","danger"); return redirect(url_for("signup"))
        conn.execute("INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)",(name,email,generate_password_hash(pw),role))
        conn.commit(); conn.close()
        flash("Account created. Please log in.","success")
        return redirect(url_for("login"))
    return render_template("signup.html")

@app.route("/logout-page")
@login_required
def logout_page():
    return render_template("user/logout.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    uid,name,role=session.get("user_id"),session.get("name"),session.get("role")
    if role=="admin": db.log_history(uid,name,"Logged out")
    session.clear()
    flash("You have been logged out.","info")
    return redirect(url_for("login"))

# ──────────────────────────────────────────────────────────────────────
# User: Dataset Selection
# ──────────────────────────────────────────────────────────────────────
@app.route("/user/datasets")
@user_required
def user_dataset_selection():
    conn = db.get_db()
    # Admin-uploaded datasets visible to users (unlocked)
    admin_datasets = conn.execute(
        "SELECT * FROM datasets WHERE is_locked=0 AND source_type='admin' ORDER BY id DESC"
    ).fetchall()
    # This user's own uploads
    user_datasets = conn.execute(
        "SELECT * FROM datasets WHERE is_locked=0 AND source_type='user_upload' AND uploaded_by=? ORDER BY id DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()
    return render_template("user/dataset_selection.html",
        admin_datasets=admin_datasets,
        user_datasets=user_datasets,
        sample_datasets=SAMPLE_DATASETS)

@app.route("/user/datasets/upload", methods=["POST"])
@user_required
def user_upload_dataset():
    name = request.form.get("name","").strip()
    file = request.files.get("file")
    if not name or not file or not file.filename:
        flash("Dataset name and file are required.","danger")
        return redirect(url_for("user_dataset_selection"))
    ext = file.filename.rsplit(".",1)[-1].lower() if "." in file.filename else ""
    if ext not in ("csv","json"):
        flash("Only CSV and JSON files are supported.","danger")
        return redirect(url_for("user_dataset_selection"))
    filename = secure_filename(file.filename)
    unique   = f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{filename}"
    filepath = os.path.join(UPLOAD_FOLDER, unique)
    file.save(filepath)
    conn=db.get_db()
    conn.execute("INSERT INTO datasets (name,description,filename,filepath,uploaded_by,source_type) VALUES (?,?,?,?,?,?)",
                 (name,"User uploaded dataset",filename,unique,session["user_id"],"user_upload"))
    conn.commit(); conn.close()
    db.add_block(f"User dataset uploaded: '{name}' by {session['name']}")
    flash(f"Dataset '{name}' uploaded successfully.","success")
    # Auto-redirect straight to dashboard
    conn2=db.get_db()
    ds=conn2.execute("SELECT id FROM datasets WHERE filepath=?",(unique,)).fetchone()
    conn2.close()
    if ds:
        return redirect(url_for("user_dashboard",type="user_upload",id=ds["id"]))
    return redirect(url_for("user_dataset_selection"))

@app.route("/user/datasets/json-import", methods=["POST"])
@user_required
def user_import_json():
    name=request.form.get("name","").strip()
    json_data=request.form.get("json_data","").strip()
    if not name or not json_data:
        flash("Name and JSON data are required.","danger")
        return redirect(url_for("user_dataset_selection"))
    try:
        parsed=json.loads(json_data)
        if isinstance(parsed,list) and parsed:
            headers=list(parsed[0].keys()); rows=parsed
        elif isinstance(parsed,dict):
            headers=list(parsed.keys()); rows=[parsed]
        else:
            flash("JSON must be an object or array of objects.","danger")
            return redirect(url_for("user_dataset_selection"))
        filename=secure_filename(f"{name.replace(' ','_')}.csv")
        unique=f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{filename}"
        fp=os.path.join(UPLOAD_FOLDER,unique)
        with open(fp,"w",newline="",encoding="utf-8") as f:
            writer=csv.DictWriter(f,fieldnames=headers); writer.writeheader(); writer.writerows(rows)
        conn=db.get_db()
        conn.execute("INSERT INTO datasets (name,description,filename,filepath,uploaded_by,source_type) VALUES (?,?,?,?,?,?)",
                     (name,"Imported from JSON",filename,unique,session["user_id"],"user_upload"))
        conn.commit()
        ds=conn.execute("SELECT id FROM datasets WHERE filepath=?",(unique,)).fetchone()
        conn.close()
        flash(f"JSON dataset '{name}' imported.","success")
        if ds:
            return redirect(url_for("user_dashboard",type="user_upload",id=ds["id"]))
    except json.JSONDecodeError:
        flash("Invalid JSON format.","danger")
    return redirect(url_for("user_dataset_selection"))

# ──────────────────────────────────────────────────────────────────────
# User: Dashboard
# ──────────────────────────────────────────────────────────────────────
@app.route("/user/dashboard")
@user_required
def user_dashboard():
    ds_type = request.args.get("type","")
    ds_id   = request.args.get("id","")
    headers, rows, dataset_name = [], [], ""
    if ds_type and ds_id:
        headers, rows, dataset_name = load_dataset(ds_type, ds_id)
    return render_template("user/dashboard.html",
        headers=headers, rows=rows,
        dataset_name=dataset_name,
        dataset_type=ds_type,
        selected_dataset_id=ds_id)

# ──────────────────────────────────────────────────────────────────────
# User: Chatbot  (session-based)
# ──────────────────────────────────────────────────────────────────────
@app.route("/user/chatbot")
@user_required
def user_chatbot():
    ds_type = request.args.get("type","")
    ds_id   = request.args.get("id","")
    headers, rows, dataset_name = [], [], ""
    if ds_type and ds_id:
        headers, rows, dataset_name = load_dataset(ds_type, ds_id)

    conn = db.get_db()
    chat_sessions = conn.execute(
        "SELECT * FROM chat_sessions WHERE user_id=? ORDER BY id DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()
    return render_template("user/chatbot.html",
        headers=headers, rows=rows, dataset_name=dataset_name,
        dataset_type=ds_type, selected_dataset_id=ds_id,
        chat_sessions=chat_sessions, active_session=None, messages=[])

@app.route("/user/chatbot/<int:session_id>")
@user_required
def user_chatbot_session(session_id):
    conn = db.get_db()
    active = conn.execute("SELECT * FROM chat_sessions WHERE id=? AND user_id=?",
                          (session_id,session["user_id"])).fetchone()
    if not active: conn.close(); abort(404)
    messages = conn.execute("SELECT * FROM chat_messages WHERE session_id=? ORDER BY id ASC",(session_id,)).fetchall()
    chat_sessions = conn.execute("SELECT * FROM chat_sessions WHERE user_id=? ORDER BY id DESC",(session["user_id"],)).fetchall()
    conn.close()

    ds_type = active["ds_type"] or ""
    ds_id   = active["ds_id"]   or ""
    headers, rows, dataset_name = [], [], ""
    if ds_type and ds_id:
        headers, rows, dataset_name = load_dataset(ds_type, ds_id)

    return render_template("user/chatbot.html",
        headers=headers, rows=rows, dataset_name=dataset_name,
        dataset_type=ds_type, selected_dataset_id=ds_id,
        chat_sessions=chat_sessions, active_session=active, messages=messages)

@app.route("/user/chat/new", methods=["POST"])
@user_required
def user_new_chat():
    ds_type = request.form.get("ds_type","")
    ds_id   = request.form.get("ds_id","")
    _, _, name = load_dataset(ds_type, ds_id) if ds_type and ds_id else ([], [], "")
    title = f"Chat – {name}" if name else "New Chat"
    conn=db.get_db()
    cur=conn.execute("INSERT INTO chat_sessions (user_id,title,ds_type,ds_id) VALUES (?,?,?,?)",
                     (session["user_id"],title,ds_type,ds_id))
    nid=cur.lastrowid; conn.commit(); conn.close()
    return redirect(url_for("user_chatbot_session",session_id=nid))

@app.route("/user/chat/ask", methods=["POST"])
@user_required
def user_chatbot_ask():
    question   = request.form.get("question","").strip()
    session_id = request.form.get("session_id","")
    if not question or not session_id:
        return jsonify({"answer":"Invalid request."})

    conn=db.get_db()
    cs=conn.execute("SELECT * FROM chat_sessions WHERE id=? AND user_id=?",(session_id,session["user_id"])).fetchone()
    if not cs: conn.close(); return jsonify({"answer":"Session not found."})

    ds_type=cs["ds_type"] or ""; ds_id=cs["ds_id"] or ""
    headers,rows,dataset_name=load_dataset(ds_type,ds_id) if ds_type and ds_id else ([],[],  "")

    # Save user message
    conn.execute("INSERT INTO chat_messages (session_id,role,content) VALUES (?,?,?)",(session_id,"user",question))
    conn.commit()

    # Generate AI answer
    answer = ai_answer(question, headers, rows, dataset_name)

    conn.execute("INSERT INTO chat_messages (session_id,role,content) VALUES (?,?,?)",(session_id,"assistant",answer))
    conn.commit(); conn.close()
    return jsonify({"answer":answer})

def ai_answer(question, headers, rows, dataset_name):
    """Rule-based dataset-aware answer engine."""
    if not dataset_name or not headers:
        return ("No dataset loaded. Please select a dataset from Dataset Selection first, "
                "then open the chatbot via the Dashboard or Dataset Selection page.")

    q = question.lower()
    n = len(rows)
    ncols = len(headers)

    def col_vals(col):
        return [r.get(col,"") for r in rows if str(r.get(col,"")).strip() not in ("","None","null","NULL","nan","NaN")]

    def num_vals(col):
        out=[]
        for r in rows:
            try: out.append(float(str(r.get(col,"")).replace(",","")))
            except: pass
        return out

    def is_num(col):
        nv=num_vals(col); cv=col_vals(col)
        return len(nv) > len(cv)*0.6 if cv else False

    num_cols=[h for h in headers if is_num(h)]
    txt_cols=[h for h in headers if not is_num(h)]

    def avg(a): return sum(a)/len(a) if a else 0

    # ── Dispatch ──────────────────────────────────────────────────────
    if any(w in q for w in ["how many row","row count","size","total row","number of row"]):
        return (f"**{dataset_name}** has **{n} rows** and **{ncols} columns**.\n\n"
                f"Columns: {', '.join(headers[:12])}{'…' if ncols>12 else ''}")

    if any(w in q for w in ["column","field","feature","variable","what col"]):
        lines="\n".join(f"• **{h}** – {'numeric' if is_num(h) else 'text'}" for h in headers)
        return f"**{dataset_name}** has {ncols} columns:\n\n{lines}"

    if any(w in q for w in ["summary","describe","overview","about this","tell me about"]):
        missing=sum(1 for r in rows for h in headers if str(r.get(h,"")).strip() in ("","None","null","NULL","nan","NaN"))
        lines=[f"• **Rows:** {n}", f"• **Columns:** {ncols}",
               f"• **Numeric columns ({len(num_cols)}):** {', '.join(num_cols[:8])}{'…' if len(num_cols)>8 else ''}",
               f"• **Text columns ({len(txt_cols)}):** {', '.join(txt_cols[:8])}{'…' if len(txt_cols)>8 else ''}",
               f"• **Missing values:** {missing}"]
        return f"**Summary of {dataset_name}:**\n\n" + "\n".join(lines)

    if any(w in q for w in ["average","mean","avg"]):
        if not num_cols: return f"No numeric columns found in **{dataset_name}**."
        lines=[f"• **{c}:** {avg(num_vals(c)):.3f}" for c in num_cols[:8]]
        return f"**Averages in {dataset_name}:**\n\n"+"\n".join(lines)

    if any(w in q for w in ["maximum","max ","highest","largest"]):
        if not num_cols: return "No numeric columns found."
        lines=[f"• **{c}:** {max(num_vals(c)):.3f}" for c in num_cols[:8] if num_vals(c)]
        return f"**Maximum values in {dataset_name}:**\n\n"+"\n".join(lines)

    if any(w in q for w in ["minimum","min ","lowest","smallest"]):
        if not num_cols: return "No numeric columns found."
        lines=[f"• **{c}:** {min(num_vals(c)):.3f}" for c in num_cols[:8] if num_vals(c)]
        return f"**Minimum values in {dataset_name}:**\n\n"+"\n".join(lines)

    if any(w in q for w in ["missing","null","empty","blank","nan"]):
        total_cells=n*ncols
        missing=sum(1 for r in rows for h in headers if str(r.get(h,"")).strip() in ("","None","null","NULL","nan","NaN"))
        pct=missing/total_cells*100 if total_cells else 0
        per_col=[f"• **{h}:** {sum(1 for r in rows if str(r.get(h,'')).strip() in ('','None','null','NULL','nan','NaN'))}" for h in headers[:10]]
        return (f"**Missing values in {dataset_name}:**\n\n"
                f"Total: **{missing}** out of {total_cells} cells ({pct:.1f}%)\n\n"
                "By column:\n"+"\n".join(per_col))

    if any(w in q for w in ["preview","first","sample row","top","show me"]):
        if not rows: return "The dataset appears to be empty."
        header_line=" | ".join(headers[:6])
        sep=" | ".join(["---"]*min(6,ncols))
        data_lines=[" | ".join(str(r.get(h,""))[:15] for h in headers[:6]) for r in rows[:5]]
        return (f"**Preview of {dataset_name}** (first 5 rows, first 6 columns):\n\n"
                f"| {header_line} |\n| {sep} |\n"+"".join(f"| {l} |\n" for l in data_lines))

    if any(w in q for w in ["unique","distinct","how many unique","different value"]):
        lines=[f"• **{h}:** {len(set(str(r.get(h,'')) for r in rows))} unique" for h in headers[:10]]
        return f"**Unique values per column in {dataset_name}:**\n\n"+"\n".join(lines)

    if any(w in q for w in ["std","standard deviation","variance","spread"]):
        if not num_cols: return "No numeric columns found."
        lines=[]
        for c in num_cols[:8]:
            nv=num_vals(c)
            if nv:
                m=avg(nv); sd=(avg([(x-m)**2 for x in nv]))**.5
                lines.append(f"• **{c}:** std={sd:.3f}, var={sd**2:.3f}")
        return f"**Standard deviations in {dataset_name}:**\n\n"+"\n".join(lines)

    if any(w in q for w in ["insight","pattern","trend","correlation","notable","interesting"]):
        insights=[]
        if num_cols:
            biggest=max(num_cols, key=lambda c:avg(num_vals(c)) if num_vals(c) else 0)
            insights.append(f"🔢 **{biggest}** has the highest average value ({avg(num_vals(biggest)):.2f}).")
        if txt_cols:
            c=txt_cols[0]; freq={}
            for r in rows:
                v=str(r.get(c,"")).strip()
                if v: freq[v]=freq.get(v,0)+1
            if freq:
                top=max(freq,key=freq.get)
                insights.append(f"📊 Most common **{c}** value: '{top}' ({freq[top]} times, {freq[top]/n*100:.1f}% of rows).")
        missing=sum(1 for r in rows for h in headers if str(r.get(h,"")).strip() in ("","None","null","NULL","nan","NaN"))
        pct=missing/(n*ncols)*100 if n*ncols else 0
        insights.append(f"✅ Data completeness: **{100-pct:.1f}%** (missing: {missing} cells).")
        insights.append(f"📏 Dataset has {n} rows and {ncols} columns ({len(num_cols)} numeric, {len(txt_cols)} text).")
        return f"**Key Insights from {dataset_name}:**\n\n"+"\n".join(insights)

    if any(w in q for w in ["compar","numeric col","range"]):
        if not num_cols: return "No numeric columns found."
        lines=[f"• **{c}:** min={min(num_vals(c)):.2f}, max={max(num_vals(c)):.2f}, avg={avg(num_vals(c)):.2f}" for c in num_cols[:8] if num_vals(c)]
        return f"**Numeric column ranges in {dataset_name}:**\n\n"+"\n".join(lines)

    # Specific column lookup
    for h in headers:
        if h.lower() in q:
            nv=num_vals(h); cv=col_vals(h)
            if nv:
                return (f"**Column '{h}' in {dataset_name}:**\n\n"
                        f"• Type: numeric\n• Count: {len(nv)}\n• Min: {min(nv):.3f}\n"
                        f"• Max: {max(nv):.3f}\n• Average: {avg(nv):.3f}\n"
                        f"• Std Dev: {(avg([(x-avg(nv))**2 for x in nv]))**.5:.3f}")
            else:
                freq={}
                for v in cv: freq[str(v)]=freq.get(str(v),0)+1
                top5=sorted(freq.items(),key=lambda x:-x[1])[:5]
                return (f"**Column '{h}' in {dataset_name}:**\n\n"
                        f"• Type: text\n• Non-null: {len(cv)}\n"
                        f"• Unique values: {len(freq)}\n"
                        f"• Top values:\n"+"\n".join(f"  – '{v}': {c}" for v,c in top5))

    # Default
    return (f"I'm analyzing **{dataset_name}** ({n} rows, {ncols} columns). "
            f"You can ask me:\n\n"
            f"• **Summary / Overview** – general stats\n"
            f"• **Average / Min / Max** – numeric stats\n"
            f"• **Missing values** – data quality\n"
            f"• **Preview** – first rows\n"
            f"• **Unique values** – per column\n"
            f"• **Insights / Patterns** – key findings\n"
            f"• **Column name** – stats for a specific column\n"
            f"• **Compare columns** – ranges side-by-side\n\n"
            f"What would you like to know?")

@app.route("/user/chat/session/delete/<int:session_id>", methods=["POST"])
@user_required
def user_delete_chat_session(session_id):
    conn=db.get_db()
    conn.execute("DELETE FROM chat_messages WHERE session_id=?",(session_id,))
    conn.execute("DELETE FROM chat_sessions WHERE id=? AND user_id=?",(session_id,session["user_id"]))
    conn.commit(); conn.close()
    flash("Chat deleted.","info")
    return redirect(url_for("user_chatbot"))

@app.route("/user/chat/delete-all", methods=["POST"])
@user_required
def user_delete_all_chat_sessions():
    conn=db.get_db()
    sessions=conn.execute("SELECT id FROM chat_sessions WHERE user_id=?",(session["user_id"],)).fetchall()
    for s in sessions:
        conn.execute("DELETE FROM chat_messages WHERE session_id=?",(s["id"],))
    conn.execute("DELETE FROM chat_sessions WHERE user_id=?",(session["user_id"],))
    conn.commit(); conn.close()
    flash("All chat history deleted.","info")
    return redirect(url_for("user_chatbot"))

# ──────────────────────────────────────────────────────────────────────
# User: Chat History (legacy table-based)
# ──────────────────────────────────────────────────────────────────────
@app.route("/user/history")
@user_required
def user_history():
    chat_history = db.get_chat_history(session["user_id"], limit=100)
    return render_template("user/history.html", chat_history=chat_history)

@app.route("/user/history/delete/<int:chat_id>", methods=["POST"])
@user_required
def user_delete_chat(chat_id):
    db.delete_chat(chat_id, session["user_id"])
    flash("Entry deleted.","info")
    return redirect(url_for("user_history"))

@app.route("/user/history/delete-all", methods=["POST"])
@user_required
def user_delete_all_chat():
    db.delete_all_chat(session["user_id"])
    flash("All history cleared.","info")
    return redirect(url_for("user_history"))

# ──────────────────────────────────────────────────────────────────────
# User: Profile, Requests
# ──────────────────────────────────────────────────────────────────────
@app.route("/user/my-requests")
@user_required
def user_my_requests():
    conn=db.get_db()
    rows=conn.execute("SELECT r.*,d.name AS dataset_name FROM requests r JOIN datasets d ON d.id=r.dataset_id WHERE r.user_id=? ORDER BY r.id DESC",(session["user_id"],)).fetchall()
    conn.close()
    return render_template("user/my_requests.html", requests=rows)

@app.route("/user/profile")
@user_required
def user_profile():
    conn=db.get_db(); user=conn.execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone(); conn.close()
    return render_template("user/profile.html", user=user)

@app.route("/user/profile/edit", methods=["POST"])
@user_required
def user_edit_profile():
    name=request.form.get("name","").strip(); email=request.form.get("email","").strip().lower()
    bio=request.form.get("bio","").strip(); new_pw=request.form.get("new_password","")
    av_file=request.files.get("avatar")
    if not name or not email: flash("Name and email required.","danger"); return redirect(url_for("user_profile"))
    conn=db.get_db()
    if conn.execute("SELECT id FROM users WHERE email=? AND id!=?",(email,session["user_id"])).fetchone():
        conn.close(); flash("Email in use.","danger"); return redirect(url_for("user_profile"))
    av_fn=session.get("avatar")
    if av_file and av_file.filename:
        ext=av_file.filename.rsplit(".",1)[-1].lower()
        if ext not in ALLOWED_AVATAR: conn.close(); flash("Invalid image type.","danger"); return redirect(url_for("user_profile"))
        av_fn=f"user_{session['user_id']}_{datetime.now().strftime('%Y%m%d%H%M%S')}.{ext}"
        av_file.save(os.path.join(AVATAR_FOLDER,av_fn))
    if new_pw:
        conn.execute("UPDATE users SET name=?,email=?,bio=?,avatar=?,password_hash=? WHERE id=?",
                     (name,email,bio,av_fn,generate_password_hash(new_pw),session["user_id"]))
    else:
        conn.execute("UPDATE users SET name=?,email=?,bio=?,avatar=? WHERE id=?",
                     (name,email,bio,av_fn,session["user_id"]))
    conn.commit(); conn.close()
    session["name"]=name; session["email"]=email; session["avatar"]=av_fn
    flash("Profile updated.","success"); return redirect(url_for("user_profile"))

@app.route("/notifications/mark-read", methods=["POST"])
@login_required
def mark_notifications_read():
    conn=db.get_db(); conn.execute("UPDATE notifications SET is_read=1 WHERE user_id=?",(session["user_id"],)); conn.commit(); conn.close()
    return redirect(request.referrer or url_for("index"))

# ──────────────────────────────────────────────────────────────────────
# Admin routes (unchanged)
# ──────────────────────────────────────────────────────────────────────
@app.route("/admin/datasets", methods=["GET","POST"])
@admin_required
def admin_datasets():
    conn=db.get_db()
    if request.method=="POST":
        name=request.form.get("name","").strip(); desc=request.form.get("description","").strip(); file=request.files.get("file")
        if not name or not file or not file.filename: flash("Name and file required.","danger"); return redirect(url_for("admin_datasets"))
        filename=secure_filename(file.filename); unique=f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{filename}"
        file.save(os.path.join(UPLOAD_FOLDER,unique))
        conn.execute("INSERT INTO datasets (name,description,filename,filepath,uploaded_by,source_type) VALUES (?,?,?,?,?,?)",
                     (name,desc,filename,unique,session["user_id"],"admin"))
        conn.commit()
        db.add_block(f"Dataset uploaded: '{name}' by {session['name']}")
        db.log_history(session["user_id"],session["name"],"Dataset uploaded",name)
        for u in conn.execute("SELECT id FROM users WHERE role='user'").fetchall():
            db.add_notification(u["id"],f"New dataset available: {name}")
        conn.close(); flash(f"Dataset '{name}' uploaded.","success"); return redirect(url_for("admin_datasets"))
    datasets=conn.execute("SELECT d.*,u.name AS uploader_name FROM datasets d JOIN users u ON u.id=d.uploaded_by ORDER BY d.id DESC").fetchall()
    conn.close(); return render_template("admin/datasets.html",datasets=datasets)

@app.route("/admin/datasets/delete/<int:dataset_id>", methods=["POST"])
@admin_required
def admin_delete_dataset(dataset_id):
    conn=db.get_db(); ds=conn.execute("SELECT * FROM datasets WHERE id=?",(dataset_id,)).fetchone()
    if not ds: conn.close(); abort(404)
    fp=os.path.join(UPLOAD_FOLDER,ds["filepath"])
    if os.path.exists(fp): os.remove(fp)
    conn.execute("DELETE FROM requests WHERE dataset_id=?",(dataset_id,)); conn.execute("DELETE FROM datasets WHERE id=?",(dataset_id,)); conn.commit(); conn.close()
    db.add_block(f"Dataset deleted: '{ds['name']}' by {session['name']}")
    db.log_history(session["user_id"],session["name"],"Dataset deleted",ds["name"])
    flash(f"Dataset '{ds['name']}' deleted.","info"); return redirect(url_for("admin_datasets"))

@app.route("/admin/datasets/lock/<int:dataset_id>", methods=["POST"])
@admin_required
def admin_toggle_lock_dataset(dataset_id):
    conn=db.get_db(); ds=conn.execute("SELECT * FROM datasets WHERE id=?",(dataset_id,)).fetchone()
    if not ds: conn.close(); abort(404)
    ns=0 if ds["is_locked"] else 1
    conn.execute("UPDATE datasets SET is_locked=? WHERE id=?",(ns,dataset_id)); conn.commit(); conn.close()
    aw="locked" if ns else "unlocked"
    db.add_block(f"Dataset {aw}: '{ds['name']}' by {session['name']}")
    db.log_history(session["user_id"],session["name"],f"Dataset {aw}",ds["name"])
    flash(f"Dataset '{ds['name']}' {aw}.","success" if ns==0 else "info")
    return redirect(request.referrer or url_for("admin_datasets"))

@app.route("/datasets/download/<int:dataset_id>")
@login_required
def download_dataset(dataset_id):
    conn=db.get_db(); ds=conn.execute("SELECT * FROM datasets WHERE id=?",(dataset_id,)).fetchone(); conn.close()
    if not ds: abort(404)
    return send_from_directory(UPLOAD_FOLDER,ds["filepath"],as_attachment=True,download_name=ds["filename"])

@app.route("/admin/requests")
@admin_required
def admin_requests():
    conn=db.get_db()
    rows=conn.execute("SELECT r.*,u.name AS user_name,d.name AS dataset_name,d.is_locked AS dataset_locked FROM requests r JOIN users u ON u.id=r.user_id JOIN datasets d ON d.id=r.dataset_id ORDER BY r.id DESC").fetchall()
    conn.close(); return render_template("admin/requests.html",requests=rows)

@app.route("/admin/requests/<int:request_id>/<string:decision>", methods=["POST"])
@admin_required
def admin_decide_request(request_id, decision):
    if decision not in ("approve","reject"): abort(400)
    ns="Approved" if decision=="approve" else "Rejected"
    conn=db.get_db()
    req=conn.execute("SELECT r.*,u.name AS user_name,d.name AS dataset_name FROM requests r JOIN users u ON u.id=r.user_id JOIN datasets d ON d.id=r.dataset_id WHERE r.id=?",(request_id,)).fetchone()
    if not req: conn.close(); abort(404)
    conn.execute("UPDATE requests SET status=?,updated_at=datetime('now') WHERE id=?",(ns,request_id)); conn.commit(); conn.close()
    db.add_block(f"Request {ns.lower()}: '{req['dataset_name']}' for {req['user_name']}")
    db.log_history(session["user_id"],session["name"],f"Request {ns.lower()}",f"{req['user_name']} / {req['dataset_name']}")
    db.add_notification(req["user_id"],f"Your request for '{req['dataset_name']}' was {ns.lower()}.")
    flash(f"Request {ns.lower()}.","success" if decision=="approve" else "info")
    return redirect(url_for("admin_requests"))

@app.route("/admin/blockchain")
@admin_required
def admin_blockchain():
    conn=db.get_db(); blocks=conn.execute("SELECT * FROM blockchain ORDER BY block_index DESC").fetchall(); conn.close()
    return render_template("admin/blockchain.html",blocks=blocks)

@app.route("/admin/history")
@admin_required
def admin_history():
    conn=db.get_db(); rows=conn.execute("SELECT * FROM history ORDER BY id DESC").fetchall(); conn.close()
    return render_template("admin/history.html",history=rows)

PROTECTED = {"Logged in","Logged out"}

@app.route("/admin/history/delete/<int:history_id>", methods=["POST"])
@admin_required
def admin_delete_history(history_id):
    conn=db.get_db(); entry=conn.execute("SELECT * FROM history WHERE id=?",(history_id,)).fetchone()
    if not entry: conn.close(); abort(404)
    if entry["action"] in PROTECTED: conn.close(); flash("Login/logout records can't be deleted.","danger"); return redirect(url_for("admin_history"))
    conn.execute("DELETE FROM history WHERE id=?",(history_id,)); conn.commit(); conn.close()
    flash("Entry deleted.","info"); return redirect(url_for("admin_history"))

@app.route("/admin/profile")
@admin_required
def admin_profile():
    conn=db.get_db(); user=conn.execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone()
    stats={"datasets":conn.execute("SELECT COUNT(*) c FROM datasets").fetchone()["c"],
           "pending":conn.execute("SELECT COUNT(*) c FROM requests WHERE status='Pending'").fetchone()["c"],
           "blocks":conn.execute("SELECT COUNT(*) c FROM blockchain").fetchone()["c"]}
    conn.close(); return render_template("admin/profile.html",user=user,stats=stats)

@app.route("/admin/profile/edit", methods=["POST"])
@admin_required
def admin_edit_profile():
    name=request.form.get("name","").strip(); email=request.form.get("email","").strip().lower()
    bio=request.form.get("bio","").strip(); new_pw=request.form.get("new_password",""); av_file=request.files.get("avatar")
    if not name or not email: flash("Name and email required.","danger"); return redirect(url_for("admin_profile"))
    conn=db.get_db()
    if conn.execute("SELECT id FROM users WHERE email=? AND id!=?",(email,session["user_id"])).fetchone():
        conn.close(); flash("Email in use.","danger"); return redirect(url_for("admin_profile"))
    av_fn=session.get("avatar")
    if av_file and av_file.filename:
        ext=av_file.filename.rsplit(".",1)[-1].lower()
        if ext not in ALLOWED_AVATAR: conn.close(); flash("Invalid image type.","danger"); return redirect(url_for("admin_profile"))
        av_fn=f"admin_{session['user_id']}_{datetime.now().strftime('%Y%m%d%H%M%S')}.{ext}"
        av_file.save(os.path.join(AVATAR_FOLDER,av_fn))
    if new_pw:
        conn.execute("UPDATE users SET name=?,email=?,bio=?,avatar=?,password_hash=? WHERE id=?",(name,email,bio,av_fn,generate_password_hash(new_pw),session["user_id"]))
    else:
        conn.execute("UPDATE users SET name=?,email=?,bio=?,avatar=? WHERE id=?",(name,email,bio,av_fn,session["user_id"]))
    conn.commit(); conn.close()
    session["name"]=name; session["email"]=email; session["avatar"]=av_fn
    db.log_history(session["user_id"],name,"Profile updated")
    flash("Profile updated.","success"); return redirect(url_for("admin_profile"))

@app.errorhandler(403)
def forbidden(e): return render_template("error.html",code=403,message="You don't have access to this page."),403

@app.errorhandler(404)
def not_found(e): return render_template("error.html",code=404,message="Page not found."),404

if __name__=="__main__":
    app.run(debug=True,host="0.0.0.0",port=5000)
