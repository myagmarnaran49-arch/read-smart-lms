import os
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-secret-before-deploy")
db_url = os.environ.get("DATABASE_URL", "sqlite:///read_smart.db")
if db_url.startswith("postgres://"): db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)

class User(db.Model):
    id=db.Column(db.Integer, primary_key=True)
    username=db.Column(db.String(80), unique=True, nullable=False)
    password_hash=db.Column(db.String(255), nullable=False)
    role=db.Column(db.String(20), nullable=False, default="student")
    display_name=db.Column(db.String(120), nullable=False)
    grade=db.Column(db.String(10), default="3")
    is_approved=db.Column(db.Boolean, nullable=False, default=True)
    def set_password(self,p): self.password_hash=generate_password_hash(p)
    def check_password(self,p): return check_password_hash(self.password_hash,p)

class Reading(db.Model):
    id=db.Column(db.Integer, primary_key=True)
    title_mn=db.Column(db.String(200), nullable=False)
    title_en=db.Column(db.String(200), nullable=False)
    text_mn=db.Column(db.Text, nullable=False)
    text_en=db.Column(db.Text, nullable=False)
    language=db.Column(db.String(10), default="both")
    grade=db.Column(db.String(10), default="3")
    is_approved=db.Column(db.Boolean, nullable=False, default=True)
    subject=db.Column(db.String(30), nullable=False, default="Монгол хэл")
    level=db.Column(db.String(30), default="Эхлэл")
    questions=db.relationship("Question", backref="reading", cascade="all, delete-orphan")

class Question(db.Model):
    id=db.Column(db.Integer, primary_key=True)
    reading_id=db.Column(db.Integer, db.ForeignKey("reading.id"), nullable=False)
    prompt_mn=db.Column(db.Text, nullable=False)
    prompt_en=db.Column(db.Text, nullable=False)
    options_mn=db.Column(db.Text, nullable=False) # pipe separated
    options_en=db.Column(db.Text, nullable=False)
    answer_index=db.Column(db.Integer, nullable=False)
    explanation_mn=db.Column(db.Text, default="")
    explanation_en=db.Column(db.Text, default="")

class Submission(db.Model):
    id=db.Column(db.Integer, primary_key=True)
    user_id=db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    reading_id=db.Column(db.Integer, db.ForeignKey("reading.id"), nullable=False)
    score=db.Column(db.Integer, nullable=False)
    total=db.Column(db.Integer, nullable=False)
    answers=db.Column(db.Text, default="")
    created_at=db.Column(db.DateTime, default=datetime.utcnow)
    user=db.relationship("User")
    reading=db.relationship("Reading")


class BloomAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    reading_id = db.Column(db.Integer, db.ForeignKey("reading.id"), nullable=False)
    level = db.Column(db.String(30), nullable=False)
    response = db.Column(db.Text, nullable=False)
    confidence = db.Column(db.Integer, nullable=False, default=2)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship("User")
    reading = db.relationship("Reading")



class Feedback(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    category = db.Column(db.String(40), nullable=False, default="Санал хүсэлт")
    rating = db.Column(db.Integer, nullable=False, default=5)
    message = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="Шинэ")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship("User")


class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    endpoint = db.Column(db.String(120), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship("User")


def login_required(f):
    @wraps(f)
    def wrapped(*a,**kw):
        if not session.get("user_id"): return redirect(url_for("login"))
        return f(*a,**kw)
    return wrapped

def role_required(*roles):
    def deco(f):
        @wraps(f)
        def wrapped(*a,**kw):
            if not session.get("user_id"): return redirect(url_for("login"))
            u=db.session.get(User,session["user_id"])
            if not u or u.role not in roles: abort(403)
            return f(*a,**kw)
        return wrapped
    return deco

@app.before_request
def record_usage():
    # Нэвтэрсэн хэрэглэгчийн үндсэн хуудсанд хандсан үйлдлийг бүртгэнэ.
    if request.method == "GET" and request.endpoint not in (None, "static", "health") and session.get("user_id"):
        try:
            db.session.add(ActivityLog(user_id=session["user_id"], endpoint=request.endpoint or "unknown"))
            db.session.commit()
        except Exception:
            db.session.rollback()

@app.context_processor
def inject_user():
    return {"current_user": db.session.get(User,session.get("user_id")) if session.get("user_id") else None}

@app.route("/")
def home():
    if session.get("user_id"):
        u=db.session.get(User,session["user_id"])
        return redirect(url_for("teacher" if u.role in ("teacher","admin") else "student"))
    return render_template("home.html")

@app.route("/open-play")
def open_play():
    return render_template("open_play.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        u=User.query.filter_by(username=request.form.get("username","").strip()).first()
        if u and u.check_password(request.form.get("password","")) and u.is_approved:
            session["user_id"]=u.id
            return redirect(url_for("teacher" if u.role in ("teacher","admin") else "student"))
        flash("Нэвтрэх нэр эсвэл нууц үг буруу, эсвэл багшийн эрх хараахан зөвшөөрөгдөөгүй байна.")
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        display_name = request.form.get("display_name", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "student")
        grade = request.form.get("grade", "3")
        if role == "student" and grade not in ("3", "8", "12"):
            grade = "3"
        if len(username) < 4 or not username.replace("_", "").isalnum():
            flash("Нэвтрэх нэр 4-өөс дээш тэмдэгттэй, зөвхөн үсэг, тоо, доогуур зураастай байна.")
        elif len(display_name) < 2:
            flash("Овог нэрээ зөв оруулна уу.")
        elif len(password) < 8:
            flash("Нууц үг хамгийн багадаа 8 тэмдэгт байна.")
        elif role not in ("student", "teacher"):
            flash("Бүртгэлийн төрөл буруу байна.")
        elif User.query.filter_by(username=username).first():
            flash("Энэ нэвтрэх нэр бүртгэлтэй байна. Өөр нэр сонгоно уу.")
        else:
            approved = (role == "student")
            user = User(username=username, display_name=display_name, role=role,
                        grade=grade if role == "student" else "3", is_approved=approved)
            user.set_password(password)
            db.session.add(user); db.session.commit()
            if role == "student":
                session["user_id"] = user.id
                flash("Сурагчийн бүртгэл амжилттай. Тавтай морилно уу!")
                return redirect(url_for("student"))
            flash("Багшийн хүсэлт амжилттай илгээгдлээ. Админ зөвшөөрсний дараа нэвтрэх боломжтой.")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/admin/teachers")
@role_required("admin")
def admin_teachers():
    pending = User.query.filter_by(role="teacher", is_approved=False).order_by(User.id.desc()).all()
    approved = User.query.filter_by(role="teacher", is_approved=True).order_by(User.id.desc()).all()
    return render_template("admin_teachers.html", pending=pending, approved=approved)

@app.route("/admin/teachers/<int:user_id>/approve", methods=["POST"])
@role_required("admin")
def approve_teacher(user_id):
    user = User.query.get_or_404(user_id)
    if user.role != "teacher": abort(404)
    user.is_approved = True
    db.session.commit()
    flash(f"{user.display_name} багшийн эрхийг зөвшөөрлөө.")
    return redirect(url_for("admin_teachers"))

@app.route("/admin/teachers/<int:user_id>/reject", methods=["POST"])
@role_required("admin")
def reject_teacher(user_id):
    user = User.query.get_or_404(user_id)
    if user.role != "teacher": abort(404)
    db.session.delete(user); db.session.commit()
    flash("Багшийн хүсэлтийг устгалаа.")
    return redirect(url_for("admin_teachers"))

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("home"))

@app.route("/student")
@role_required("student")
def student():
    u=db.session.get(User,session["user_id"])
    reads=[]  # Сурагчийн өөрийн ангийн материалын хүрээнд харуулна.
    attempts=Submission.query.filter_by(user_id=u.id).order_by(Submission.created_at.desc()).all()
    return render_template("student.html", readings=reads, attempts=attempts)

@app.route("/grade3-booklet")
@role_required("student")
def grade3_booklet():
    user = db.session.get(User, session["user_id"])
    if user.grade != "3":
        abort(403)
    days = [
      "Ногооны мухлаг", "Яст мэлхий, туулай хоёр", "Тусламж", "Ах дүүс", "Хулгана, тахиа, муур гурав",
      "Нисдэг гутал", "Аав хүү хоёр", "Мэлхий, загас хоёр", "Бичиг мэдэхгүй зараа", "Хэний буруу вэ?",
      "11-р өдрийн уншлага", "12-р өдрийн уншлага", "13-р өдрийн уншлага", "14-р өдрийн уншлага", "15-р өдрийн уншлага",
      "16-р өдрийн уншлага", "17-р өдрийн уншлага", "18-р өдрийн уншлага", "19-р өдрийн уншлага", "20-р өдрийн уншлага",
      "Зөрүүд ямаа", "Шар шувуу", "Өвгөн хулгана", "Сайн найз", "Эвтэй дөрвөн амьтан",
      "Хоёр зараа", "Эрвээхэйн төрсөн өдөр", "Нохой, муур, хулгана гурав", "Хэрээ үнэг хоёр", "Чоно хэрэм хоёр"
    ]
    return render_template("grade3_booklet.html", days=days)

@app.route("/grade8-materials")
@role_required("student")
def grade8_materials():
    user = db.session.get(User, session["user_id"])
    if user.grade != "8":
        abort(403)
    units = [
      {"title":"Дүрслэн тайлбарласан эх", "subtitle":"Сэдэв, гол санаа, уран дүрслэл, хэлц", "pages":"1–6", "page":1, "icon":"🖋️", "tasks":["Түлхүүр үгийг олж, эхийн сэдэв ба гол санааг тодорхойл.","Зохиогчийн хэрэглэсэн уран дүрслэл, хэлцийг ялгаж утгыг тайлбарла.","Эхийн эхлэл, гол, төгсгөлийн санааг харьцуул.","Дүрслэл ба бодит баримтын ялгааг тайлбарла.","Зохиогчийн санааг баримтаар үнэл.","Эхийн санаанд тулгуурлан өөрийн дүрслэн тайлбарласан богино эх бич."]},
      {"title":"Тоочин тайлбарласан эх", "subtitle":"Монгол бөхөн, баримт мэдээлэл, мэдээлэн тайлбарлах", "pages":"7–11", "page":7, "icon":"🔎", "tasks":["Монгол бөхөнгийн тухай эхэд дурдсан баримтыг ол.","Эхийн гол санааг өөрийн үгээр тайлбарла.","Баримт мэдээллийг хүснэгтэд ангилан хэрэглэ.","Баримт ба үзэл бодлыг ялгаж, эхээс нотолгоо ол.","Эхийн мэдээлэл уншигчид хэр итгэл төрүүлж байгааг үнэл.","Тоочин тайлбарласан эхийн бүтэц ашиглан мэдээллийн бичвэр зохио."]},
      {"title":"Учир шалтгаан ба тайлбарлан бичих", "subtitle":"Өргөдөл, зөвлөгөө, нийлмэл үг ба өгүүлбэр", "pages":"12–16", "page":12, "icon":"🧩", "tasks":["Өргөдөл, зөвлөгөөний гол хэсгүүдийг нэрлэ.","Зөвлөгөөний зорилгыг тайлбарла.","Эхэд буй угсарсан нийлмэл үг, шалтгааны утгат өгүүлбэрийг ол.","Шалтгаан ба үр дагаврын холбоог шинжил.","Өгсөн нөхцөлд аль зөвлөгөө оновчтойг баримтаар үнэл.","Өөрийн сонгосон асуудлаар учир шалтгаантай зөвлөгөө бич."]}
    ]
    return render_template("grade8_materials.html", units=units)

@app.route("/grade12-materials")
@role_required("student")
def grade12_materials():
    user = db.session.get(User, session["user_id"])
    if user.grade != "12":
        abort(403)
    readings = Reading.query.filter_by(grade="12").order_by(Reading.id.asc()).all()
    prompts = [
      "Эхийн гол санаа, түлхүүр ойлголтыг эхээс баримттайгаар тодорхойл.",
      "Зохиогчийн санааг өөрийн үгээр тайлбарлаж, жишээ гарга.",
      "Эхийн мэдээллийг бодит нөхцөлд хэрхэн ашиглаж болохыг санал болго.",
      "Нотолгоо, таамаглал, шалтгаан-үр дагаврын холбоог задлан шинжил.",
      "Эх сурвалж, нотолгооны найдвартай байдал болон зохиогчийн байр суурийг үнэл.",
      "Эхийн санаанд тулгуурлан шинэ шийдэл, эсээний төлөвлөгөө эсвэл бүтээл боловсруул."
    ]
    return render_template("grade12_materials.html", readings=readings, prompts=prompts)

@app.route("/read/<int:rid>", methods=["GET","POST"])
@role_required("student")
def read(rid):
    reading=Reading.query.get_or_404(rid)
    lang=request.args.get("lang","mn")
    if lang not in ("mn","en"): lang="mn"
    if request.method=="POST":
        answers=[]; correct=0
        for q in reading.questions:
            raw=request.form.get(f"q{q.id}","")
            try: val=int(raw)
            except: val=-1
            answers.append(f"{q.id}:{val}")
            if val==q.answer_index: correct+=1
        total=len(reading.questions)
        score=round(correct*100/total) if total else 0
        db.session.add(Submission(user_id=session["user_id"],reading_id=rid,score=score,total=total,answers=",".join(answers)))
        db.session.commit()
        return render_template("result.html",reading=reading,score=score,correct=correct,total=total,lang=lang)
    return render_template("read.html",reading=reading,lang=lang)


BLOOM_LEVELS = [
    ("remember", "Санах", "Remember", "🧠", "Эхээс гол баримт, нэр, үйл явдлыг олж бич.", "Find and write an important fact, name, or event from the passage."),
    ("understand", "Ойлгох", "Understand", "💡", "Эхийн гол санааг өөрийн үгээр тайлбарла.", "Explain the main idea of the passage in your own words."),
    ("apply", "Хэрэглэх", "Apply", "🧭", "Эхэд гарсан санааг амьдралын бодит нөхцөлд хэрхэн хэрэглэхээ жишээгээр бич.", "Give an example of how you could use an idea from the passage in real life."),
    ("analyze", "Задлан шинжлэх", "Analyze", "🔎", "Шалтгаан ба үр дагаврыг ялгаж, эхийн аль хэсэг үүнийг нотолж байгааг бич.", "Identify a cause and an effect, and point to evidence in the passage."),
    ("evaluate", "Үнэлэх", "Evaluate", "⚖️", "Эхийн дүрийн үйлдэл эсвэл дэвшүүлсэн санааг үнэл. Яагаад ингэж бодсоноо баримтаар тайлбарла.", "Evaluate an action or idea in the passage. Support your opinion with evidence."),
    ("create", "Бүтээх", "Create", "🎨", "Эхийн санаанд тулгуурлан өөр төгсгөл, богино үргэлжлэл эсвэл бүтээлч шийдэл зохио.", "Create an alternative ending, a short continuation, or an original solution inspired by the passage."),
]

@app.route("/bloom/<int:rid>", methods=["GET", "POST"])
@role_required("student")
def bloom_game(rid):
    reading = Reading.query.get_or_404(rid)
    lang = request.args.get("lang", "mn")
    if lang not in ("mn", "en"):
        lang = "mn"
    if request.method == "POST":
        saved = 0
        for key, mn, en, icon, prompt_mn, prompt_en in BLOOM_LEVELS:
            response = request.form.get("answer_" + key, "").strip()
            if response:
                try:
                    confidence = int(request.form.get("confidence_" + key, "2"))
                except ValueError:
                    confidence = 2
                confidence = max(1, min(3, confidence))
                db.session.add(BloomAttempt(user_id=session["user_id"], reading_id=rid,
                    level=key, response=response[:5000], confidence=confidence))
                saved += 1
        db.session.commit()
        flash((f"{saved} даалгаврын хариулт хадгалагдлаа. Бүтээлч хариултаа багштайгаа ярилцаарай!" if lang == "mn" else f"{saved} task responses saved. Discuss your creative answers with your teacher!"))
        return redirect(url_for("bloom_game", rid=rid, lang=lang))
    history = BloomAttempt.query.filter_by(user_id=session["user_id"], reading_id=rid).order_by(BloomAttempt.created_at.desc()).all()
    return render_template("bloom.html", reading=reading, lang=lang, levels=BLOOM_LEVELS, history=history)

@app.route("/teacher/bloom-reports")
@role_required("teacher", "admin")
def bloom_reports():
    attempts = BloomAttempt.query.order_by(BloomAttempt.created_at.desc()).limit(500).all()
    summary = []
    for key, mn, en, icon, prompt_mn, prompt_en in BLOOM_LEVELS:
        rows = [a for a in attempts if a.level == key]
        summary.append({"key": key, "mn": mn, "en": en, "icon": icon, "count": len(rows),
                        "confidence": round(sum(a.confidence for a in rows) / len(rows), 1) if rows else 0})
    return render_template("bloom_reports.html", attempts=attempts, summary=summary)

@app.route("/teacher/bloom-reports.csv")
@role_required("teacher", "admin")
def bloom_reports_csv():
    import csv, io
    from flask import Response
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Student", "Grade", "Reading", "Bloom level", "Response", "Self rating (1-3)", "Date UTC"])
    rows = BloomAttempt.query.order_by(BloomAttempt.created_at.desc()).all()
    labels = {x[0]: x[1] for x in BLOOM_LEVELS}
    for a in rows:
        writer.writerow([a.user.display_name, a.user.grade, a.reading.title_mn, labels.get(a.level, a.level), a.response, a.confidence, a.created_at.strftime("%Y-%m-%d %H:%M")])
    return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=bu_smart_bloom_progress.csv"})

@app.route("/teacher")
@role_required("teacher","admin")
def teacher():
    readings=[]  # Өмнөх туршилтын/хамааралгүй эхүүдийг шинэ сургалтын санд харуулахгүй.
    students=User.query.filter_by(role="student").all()
    submissions=Submission.query.order_by(Submission.created_at.desc()).limit(100).all()
    return render_template("teacher.html",readings=readings,students=students,submissions=submissions)

@app.route("/teacher/reading/new", methods=["GET","POST"])
@role_required("teacher","admin")
def new_reading():
    if request.method=="POST":
        r=Reading(title_mn=request.form["title_mn"],title_en=request.form["title_en"],
          text_mn=request.form["text_mn"],text_en=request.form["text_en"],
          grade=request.form["grade"] if request.form["grade"] in ("3", "8", "12") else "3",subject=request.form.get("subject","Монгол хэл"),level=request.form["level"])
        db.session.add(r); db.session.flush()
        for i in range(1,6):
            prompt=request.form.get(f"q{i}_mn","").strip()
            if prompt:
                db.session.add(Question(reading_id=r.id,prompt_mn=prompt,prompt_en=request.form.get(f"q{i}_en",""),
                  options_mn=request.form.get(f"opts{i}_mn","").replace(",","|"),
                  options_en=request.form.get(f"opts{i}_en","").replace(",","|"),
                  answer_index=int(request.form.get(f"ans{i}",0)),
                  explanation_mn=request.form.get(f"exp{i}_mn",""),explanation_en=request.form.get(f"exp{i}_en","")))
        db.session.commit(); flash("Унших эх амжилттай нэмэгдлээ."); return redirect(url_for("teacher"))
    return render_template("new_reading.html")

@app.route("/teacher/reports")
@role_required("teacher","admin")
def reports():
    students=User.query.filter_by(role="student").all()
    data=[]
    for s in students:
        attempts=Submission.query.filter_by(user_id=s.id).all()
        avg=round(sum(x.score for x in attempts)/len(attempts)) if attempts else 0
        data.append((s, len(attempts), avg))
    return render_template("reports.html",data=data)

@app.route("/feedback", methods=["GET", "POST"])
@role_required("student", "teacher", "admin")
def feedback():
    user = db.session.get(User, session["user_id"])
    if request.method == "POST":
        message = request.form.get("message", "").strip()
        category = request.form.get("category", "Санал хүсэлт")
        try:
            rating = max(1, min(5, int(request.form.get("rating", 5))))
        except (TypeError, ValueError):
            rating = 5
        if len(message) < 5:
            flash("Сэтгэгдлээ 5-аас дээш тэмдэгтээр бичнэ үү.")
        else:
            db.session.add(Feedback(user_id=user.id, category=category, rating=rating, message=message))
            db.session.commit()
            flash("Таны санал хүсэлт амжилттай илгээгдлээ. Баярлалаа!")
            return redirect(url_for("feedback"))
    if user.role == "student":
        entries = Feedback.query.filter_by(user_id=user.id).order_by(Feedback.created_at.desc()).limit(20).all()
    else:
        entries = Feedback.query.order_by(Feedback.created_at.desc()).limit(100).all()
    return render_template("feedback.html", entries=entries)


@app.route("/teacher/usage")
@role_required("teacher", "admin")
def usage_dashboard():
    from datetime import timedelta
    now = datetime.utcnow()
    day_ago = now - timedelta(days=1)
    week_ago = now - timedelta(days=7)
    students_count = User.query.filter_by(role="student").count()
    teachers_count = User.query.filter_by(role="teacher", is_approved=True).count()
    visits_today = ActivityLog.query.filter(ActivityLog.created_at >= day_ago).count()
    visits_week = ActivityLog.query.filter(ActivityLog.created_at >= week_ago).count()
    feedback_count = Feedback.query.count()
    new_feedback = Feedback.query.filter_by(status="Шинэ").count()
    submissions_count = Submission.query.count()
    recent_activity = ActivityLog.query.order_by(ActivityLog.created_at.desc()).limit(30).all()
    return render_template("usage.html", students_count=students_count, teachers_count=teachers_count,
        visits_today=visits_today, visits_week=visits_week, feedback_count=feedback_count,
        new_feedback=new_feedback, submissions_count=submissions_count, recent_activity=recent_activity)


@app.route("/teacher/feedback/<int:feedback_id>/status", methods=["POST"])
@role_required("teacher", "admin")
def update_feedback_status(feedback_id):
    item = Feedback.query.get_or_404(feedback_id)
    status = request.form.get("status", "Шинэ")
    if status in ("Шинэ", "Хянаж байна", "Шийдвэрлэсэн"):
        item.status = status
        db.session.commit()
        flash("Санал хүсэлтийн төлөв шинэчлэгдлээ.")
    return redirect(url_for("feedback"))

@app.route("/health")
def health(): return {"status":"ok"}

def seed():
    db.create_all()
    if not User.query.filter_by(username="teacher").first():
        t=User(username="teacher",display_name="Жишиг багш",role="teacher"); t.set_password("Teacher123!")
        s=User(username="student",display_name="Жишиг сурагч",role="student",grade="7"); s.set_password("Student123!")
        db.session.add_all([t,s])
    if Reading.query.count()==0:
        r=Reading(title_mn="Усны үнэ цэнэ",title_en="The Value of Water",
          text_mn="Ус бол амьдралын үндэс юм. Хүн, амьтан, ургамал бүгд усгүйгээр амьдарч чадахгүй. Гэвч дэлхийн цэвэр усны нөөц хязгаарлагдмал. Бид усаа гамнаж, гол мөрөн, нуураа бохирдуулахгүй байх хэрэгтэй. Өдөр тутмын жижиг үйлдэл, тухайлбал шүдээ угаахдаа крантаа хаах нь ус хэмнэхэд тусална.",
          text_en="Water is essential for life. People, animals, and plants cannot live without it. However, the supply of fresh water on Earth is limited. We should save water and keep rivers and lakes clean. Small daily actions, such as turning off the tap while brushing our teeth, can help conserve water.",
          grade="7",level="Эхлэл")
        db.session.add(r); db.session.flush()
        qs=[
        ("Эхийн гол санаа юу вэ?","What is the main idea of the passage?","Усыг хэмнэж, хамгаалах хэрэгтэй|Ус үргэлж элбэг байдаг|Зөвхөн ургамал ус хэрэглэдэг","We should conserve and protect water|Water is always plentiful|Only plants use water",0,"Эх бүхэлдээ усыг хамгаалах тухай өгүүлж байна.","The passage is mainly about protecting water."),
        ("Цэвэр усны нөөц ямар вэ?","What is the supply of fresh water like?","Хязгааргүй|Хязгаарлагдмал|Огт байхгүй","Unlimited|Limited|Non-existent",1,"Эхэд цэвэр усны нөөц хязгаарлагдмал гэжээ.","The text states that fresh water is limited."),
        ("Ус хэмнэх жишээ аль нь вэ?","Which is an example of saving water?","Крантаа нээлттэй орхих|Гол руу хог хийх|Шүдээ угаахдаа крантаа хаах","Leaving the tap running|Throwing rubbish into a river|Turning off the tap while brushing",2,"Эхийн сүүлийн өгүүлбэрт энэ жишээг дурдсан.","The final sentence gives this example.")
        ]
        for a,b,c,d,e,f,g in qs:
            db.session.add(Question(reading_id=r.id,prompt_mn=a,prompt_en=b,options_mn=c,options_en=d,answer_index=e,explanation_mn=f,explanation_en=g))
    db.session.commit()

# READ SMART content bank seed: 4 bilingual passages, 5 questions each.
def seed_content_bank():
    bank = [
      {
       'grade':'7','level':'Дунд','title_mn':'Ойн экосистемийн нууц','title_en':'The Secrets of a Forest Ecosystem',
       'text_mn':'Ой мод бол олон амьд биетний хамтран оршдог нарийн тогтолцоо юм. Мод ургаж, нарны гэрлийг ашиглан өөртөө шим тэжээл бий болгоно. Өвсөн тэжээлт амьтад ургамлаар хооллож, махчин амьтад тэдгээрээр хооллодог. Харин мөөг, бичил биетэн үхсэн навч, мөчрийг задалж, хөрсөнд шим бодисыг буцаан нийлүүлдэг. Ийнхүү амьд биет бүр экосистемд тодорхой үүрэгтэй. Хэрэв нэг хэсэг нь алдагдвал бусад хэсэгт ч нөлөөлж болно. Тиймээс ойг хамгаалах нь зөвхөн модыг бус, тэнд амьдардаг бүх амьд биетнийг хамгаалж буй хэрэг юм.',
       'text_en':'A forest is a complex system where many living things depend on one another. Trees use sunlight to make their own food. Herbivores eat plants, while predators may feed on those animals. Fungi and tiny organisms break down dead leaves and branches, returning nutrients to the soil. Each living thing therefore has a role in the ecosystem. If one part disappears, other parts may be affected too. Protecting a forest means protecting not only trees but also all the living things that depend on them.',
       'qs':[
        ('Ойн экосистемд мөөг, бичил биетний үүрэг юу вэ?','What is the role of fungi and tiny organisms in a forest?','Үр тараах|Үхсэн ургамлыг задлах|Нарны гэрэл үүсгэх|Амьтдыг агнах','Spread seeds|Break down dead plants|Create sunlight|Hunt animals',1,'Тэд үхсэн навч, мөчрийг задалж шим бодисыг хөрсөнд буцаадаг.','They break down dead material and return nutrients to the soil.'),
        ('Эхийн гол санааг аль нь хамгийн сайн илэрхийлэх вэ?','Which statement best expresses the main idea?','Ойд зөвхөн мод чухал|Амьд биетүүд харилцан хамааралтай|Махчин амьтад ойг бүтээдэг|Хөрсөнд амьд биет байдаггүй','Only trees matter in a forest|Living things depend on one another|Predators create forests|There are no living things in soil',1,'Эх бүхэлдээ ойн амьд биетүүдийн харилцан хамаарлыг тайлбарласан.','The passage explains how forest organisms depend on one another.'),
        ('“Шим бодис” гэдэг нь эхэд юуг хэлж байна вэ?','What does “nutrients” refer to in the passage?','Амьд биетийн өсөлтөд хэрэгтэй бодис|Нарны туяа|Амьтдын дуу чимээ|Модны сүүдэр','Substances needed for growth|Sunlight|Animal sounds|Tree shadows',0,'Задарсан органик материал хөрсөнд ургамалд хэрэгтэй бодис нийлүүлдэг.','Decomposed material returns substances that plants need to grow.'),
        ('Нэг зүйл устахад юу тохиолдож болох вэ?','What may happen if one species disappears?','Бусад хэсэгт нөлөөлж болно|Ой шууд томорно|Бүх амьтан ижил хоолтой болно|Ямар ч өөрчлөлт гарахгүй','Other parts may be affected|The forest immediately grows larger|All animals eat the same food|Nothing changes',0,'Экосистемийн хэсгүүд хоорондоо холбоотой гэж эхэд өгүүлсэн.','The passage says the parts of an ecosystem are connected.'),
        ('Эхэд ямар төрлийн холбоог тайлбарласан бэ?','What kind of relationship does the passage describe?','Амьд биет ба орчны харилцан хамаарал|Хот ба тээврийн холбоо|Цаг агаарын урьдчилсан мэдээ|Хүмүүсийн худалдаа','Interactions among organisms and their environment|Cities and transport|Weather forecasts|Human trade',0,'Ойн экосистем дэх амьд биетүүдийн үүрэг, холбоог тайлбарласан.','It describes the roles and connections of organisms in a forest.') ]
      },
      {
       'grade':'7','level':'Эхлэл','title_mn':'Номын сангийн шинэ санаа','title_en':'A New Idea for the Library',
       'text_mn':'Сургуулийн номын сангийн ном уншигчдын тоо буурч байгааг Энхжин анзаарчээ. Тэрээр найзуудтайгаа ярилцаад “Номтой нөхөрлөе” өдөрлөг зохион байгуулах санал гаргав. Өдөрлөгөөр сурагчид дуртай номоо танилцуулж, богино хэсгээс уншиж, номын хавчуурга урлажээ. Мөн ном солилцох булан ажиллуулсан тул сурагчид уншсан номоо өөр номоор сольж болох байв. Эхний өдөрлөгт олон хүүхэд оролцож, зарим нь номын санд тогтмол ирдэг болжээ. Энхжин амжилтын нууц нь бусдыг албадаагүй, харин уншихыг сонирхолтой болгосонд оршиж байгааг ойлгов.',
       'text_en':'Enkhjin noticed that fewer students were visiting the school library. After talking with her friends, she suggested holding a “Make Friends with Books” day. Students introduced their favourite books, read short passages aloud, and made bookmarks. There was also a book exchange corner where students could trade a book they had finished for another one. Many children joined the first event, and some began visiting the library regularly. Enkhjin realised that the key to success was not forcing people to read but making reading enjoyable.',
       'qs':[
        ('Энхжин ямар асуудлыг анзаарсан бэ?','What problem did Enkhjin notice?','Номын сан хаагдсан|Номын сангаар үйлчлүүлэх сурагч цөөрсөн|Ном хүрэлцээгүй|Багш ном уншдаггүй','The library had closed|Fewer students visited the library|There were not enough books|Teachers did not read books',1,'Эхийн эхний өгүүлбэрт уншигчдын тоо буурсныг дурдсан.','The first sentence says the number of library visitors had decreased.'),
        ('Өдөрлөгөөр сурагчид юу хийсэн бэ?','What did students do at the event?','Зөвхөн кино үзсэн|Ном танилцуулж, хэсгээс уншсан|Шалгалт өгсөн|Спортын тэмцээн хийсэн','Only watched a film|Introduced books and read passages|Took an exam|Held a sports competition',1,'Эхэд ном танилцуулах, унших, хавчуурга хийхийг дурдсан.','The passage mentions book talks, reading, and bookmark making.'),
        ('Ном солилцох булангийн зорилго юу байсан бэ?','What was the purpose of the book exchange corner?','Ном худалдах|Уншсан номоо өөр номоор солих|Ном хураах|Ном засварлах','To sell books|To trade a finished book for another|To collect books|To repair books',1,'Сурагчид уншсан номоо өөр номоор сольж болох байв.','Students could exchange a book they had finished for another.'),
        ('Энхжин амжилтын нууцыг юу гэж ойлгосон бэ?','What did Enkhjin understand was the key to success?','Сурагчдыг албадах|Уншихыг сонирхолтой болгох|Номын санг хаах|Шагнал өгөх','Forcing students|Making reading enjoyable|Closing the library|Giving prizes',1,'Сүүлийн өгүүлбэрт уншихыг сонирхолтой болгосон гэжээ.','The final sentence says reading was made enjoyable.'),
        ('Энхжингийн үйлдлээс ямар чанар харагдаж байна вэ?','Which quality is shown by Enkhjin’s actions?','Санаачилгатай, хамтран ажилладаг|Хайнга|Тэвчээргүй|Бусдыг үл тоодог','Initiative and cooperation|Carelessness|Impatience|Ignoring others',0,'Тэр найзуудтайгаа ярилцаж, хамтын арга хэмжээ санаачилсан.','She discussed the idea with friends and organised a shared event.') ]
      },
      {
       'grade':'8','level':'Ахисан','title_mn':'Хотын дулаан арал','title_en':'The Urban Heat Island',
       'text_mn':'Зуны халуун өдөр хотын төв хөдөө орчноос илүү халуун байх нь бий. Үүнийг “хотын дулаан арал” гэж нэрлэдэг. Асфальт, бетон зэрэг гадаргуу нарны дулааныг шингээж, орой аажмаар буцаан ялгаруулдаг. Харин мод, ургамал сүүдэр үүсгэж, ууршилтаар орчныг сэрүүцүүлдэг. Барилга, зам олшрох тусам ногоон байгууламж багасаж, дулааны нөлөө нэмэгдэх боломжтой. Иймээс хот төлөвлөлтөд мод тарих, ногоон дээвэр байгуулах, сүүдрэвчтэй явган зам гаргах зэрэг шийдэл чухал. Эдгээр арга нь зөвхөн температурыг бууруулаад зогсохгүй, иргэдийн амьдрах орчныг таатай болгоно.',
       'text_en':'On a hot summer day, a city centre can be warmer than the surrounding countryside. This is known as the “urban heat island” effect. Surfaces such as asphalt and concrete absorb heat from the sun and release it slowly in the evening. Trees and plants, in contrast, provide shade and cool the air through evaporation. As buildings and roads expand, green spaces may shrink and heat can increase. That is why city planning can include planting trees, creating green roofs, and building shaded walking paths. These solutions can lower temperatures and make neighbourhoods more comfortable.',
       'qs':[
        ('Хотын дулаан арал үүсэхэд ямар гадаргуу нөлөөлдөг вэ?','Which surfaces contribute to the urban heat island effect?','Асфальт ба бетон|Зөвхөн усан сан|Цас ба мөс|Зүлэг ба хөрс','Asphalt and concrete|Only swimming pools|Snow and ice|Grass and soil',0,'Асфальт, бетон нарны дулааныг шингээж, аажмаар ялгаруулдаг.','Asphalt and concrete absorb solar heat and release it slowly.'),
        ('Ургамал орчныг хэрхэн сэрүүцүүлдэг вэ?','How do plants help cool the environment?','Дулаан ялгаруулж|Сүүдэр үүсгэж, ууршилтаар|Замыг өргөсгөж|Салхийг бүрэн зогсоож','By releasing heat|By providing shade and through evaporation|By widening roads|By stopping all wind',1,'Эхэд сүүдэр болон ууршилтыг хоёр механизмаар нэрлэсэн.','The passage identifies shade and evaporation as two mechanisms.'),
        ('“Ногоон байгууламж багасах” нь ямар үр дагавартай байж болох вэ?','What may result from a reduction in green spaces?','Дулааны нөлөө нэмэгдэх|Хот автоматаар сэрүүсэх|Нарны гэрэл алга болох|Бетон дулаан шингээхээ болих','The heat effect may increase|The city automatically cools|Sunlight disappears|Concrete stops absorbing heat',0,'Ногоон байгууламж багасахад сэрүүцүүлэх нөлөө буурна.','With fewer green spaces, the cooling effect is reduced.'),
        ('Эхийн зохиогч ямар шийдлийг санал болгосон бэ?','Which solution does the author suggest?','Ногоон дээвэр байгуулах|Модыг тайрах|Явган замыг халхлахгүй орхих|Бетон талбайг нэмэх','Creating green roofs|Cutting down trees|Leaving walking paths unshaded|Adding more concrete areas',0,'Ногоон дээвэр нь эхэд дурдсан хот төлөвлөлтийн шийдэл.','Green roofs are one of the city-planning solutions mentioned.'),
        ('Эхийн зорилго юу вэ?','What is the purpose of the passage?','Хотын дулааны шалтгаан ба бууруулах аргыг тайлбарлах|Хотын түүх өгүүлэх|Барилгын материал худалдах|Цаг агаарын мэдээ өгөх','To explain causes of urban heat and ways to reduce it|To tell the history of a city|To sell building materials|To give a weather report',0,'Эх үзэгдлийн шалтгаан, нөлөө, боломжит шийдлийг тайлбарласан.','The passage explains the effect, its causes, and possible solutions.') ]
      },
      {
       'grade':'8','level':'Дунд','title_mn':'Дижитал ул мөрөө хамгаалах нь','title_en':'Protecting Your Digital Footprint',
       'text_mn':'Интернэтэд хийсэн үйлдэл бүр тодорхой хэмжээний мэдээллийн ул мөр үлдээж болно. Нийтэлсэн зураг, бичсэн сэтгэгдэл, ашигласан аппликейшний мэдээлэл нь дижитал ул мөрийн нэг хэсэг юм. Зарим мэдээллийг устгасан ч бусад хүн хуулбарласан эсвэл дэлгэцийн зураг авсан байж болно. Тиймээс аливаа зүйл нийтлэхээсээ өмнө хэнд харагдах, ямар үр дагавартайг бодох хэрэгтэй. Нууц үгээ бусадтай хуваалцахгүй байх, хоёр шатлалт баталгаажуулалт ашиглах, хувийн мэдээллээ хязгаартай түгээх нь хамгаалалтад тустай. Дижитал орчинд хариуцлагатай байх нь бодит амьдрал дахь харилцаатай адил чухал.',
       'text_en':'Every action online can leave some information behind. Photos you post, comments you write, and data collected by apps can all become part of your digital footprint. Even if you delete something, another person may have copied it or taken a screenshot. Before posting, think about who may see it and what the consequences could be. Keeping passwords private, using two-step verification, and limiting the personal information you share can improve your safety. Being responsible online is as important as being responsible in face-to-face life.',
       'qs':[
        ('Дижитал ул мөрийн жишээ аль нь вэ?','Which is an example of a digital footprint?','Нийтэлсэн зураг, бичсэн сэтгэгдэл|Цаасан дэвтрийн хавтас|Гудамжны мод|Цонхны шил','Posted photos and written comments|A paper notebook cover|A street tree|A window pane',0,'Онлайнаар нийтэлсэн зураг, сэтгэгдэл мэдээллийн ул мөр үлдээнэ.','Photos and comments posted online leave information behind.'),
        ('Устгасан мэдээлэл яагаад бүрэн алга болохгүй байж болох вэ?','Why might deleted information not disappear completely?','Хэн нэгэн хуулбарласан байж болох тул|Интернэт унтардаг тул|Утас цэнэггүй болдог тул|Зураг өнгөө алддаг тул','Because someone may have copied it|Because the internet turns off|Because a phone battery runs out|Because pictures lose colour',0,'Эхэд бусад хүн хуулбарлах эсвэл дэлгэцийн зураг авах боломжтойг хэлсэн.','The passage notes that others may copy it or take screenshots.'),
        ('Нийтлэхээс өмнө юуг бодох хэрэгтэй вэ?','What should you consider before posting?','Хэнд харагдах, ямар үр дагавартайг|Зураг хэдэн өнгөтэйг|Утасны загварыг|Интернэтийн хурдыг','Who may see it and what the consequences may be|How many colours are in the photo|The phone model|The internet speed',0,'Эхэд үзэгчид болон үр дагаврыг урьдчилан бодохыг зөвлөсөн.','The passage advises considering the audience and possible consequences.'),
        ('Аль арга дижитал аюулгүй байдлыг сайжруулах вэ?','Which action can improve digital safety?','Нууц үгээ бусдад өгөх|Хоёр шатлалт баталгаажуулалт ашиглах|Бүх мэдээллээ нийтлэх|Нэг нууц үгийг хүн бүртэй хуваалцах','Sharing your password|Using two-step verification|Posting all your information|Sharing one password with everyone',1,'Хоёр шатлалт баталгаажуулалт хамгаалалтыг нэмэгдүүлдэг гэж эхэд дурдсан.','Two-step verification is listed as a way to improve safety.'),
        ('Зохиогчийн гол зөвлөмж юу вэ?','What is the author’s main advice?','Онлайнаар хариуцлагатай, болгоомжтой байх|Интернэт огт хэрэглэхгүй байх|Бусдын мэдээллийг хуулбарлах|Бүх аппликейшнийг устгах','Act responsibly and carefully online|Never use the internet|Copy other people’s information|Delete every application',0,'Эхийн төгсгөлд дижитал орчинд хариуцлагатай байхыг онцолсон.','The final sentence emphasises responsible behaviour online.') ]
      }
    ]
    for item in bank:
        if Reading.query.filter_by(title_en=item['title_en']).first():
            continue
        r = Reading(title_mn=item['title_mn'], title_en=item['title_en'], text_mn=item['text_mn'], text_en=item['text_en'], grade=item['grade'], level=item['level'], language='both')
        db.session.add(r); db.session.flush()
        for mn,en,om,oe,ai,em,ee in item['qs']:
            db.session.add(Question(reading_id=r.id, prompt_mn=mn, prompt_en=en, options_mn=om, options_en=oe, answer_index=ai, explanation_mn=em, explanation_en=ee))
    db.session.commit()


# Original bilingual starter materials: one Mongolian and one English curriculum passage per grade.
def seed_all_grades_bank():
    rows = [
      (1,'Монгол хэл','Миний өглөө','My Morning','Би өглөө босоод нүүрээ угаана. Дараа нь цайгаа ууж, цүнхээ бэлдэнэ. Би сургуульдаа баяртай явдаг.','I get up in the morning and wash my face. Then I have breakfast and pack my bag. I go to school happily.','өглөө','morning'),
      (1,'Англи хэл','Өнгө ба бөмбөг','Colours and a Ball','Надад улаан бөмбөг бий. Би бөмбөгөө найзтайгаа тоглодог. Бид инээж, хөгжилддөг.','I have a red ball. I play with my friend. We laugh and have fun.','улаан бөмбөг','red ball'),
      (2,'Монгол хэл','Цэцэрлэгийн найзууд','Friends in the Garden','Номин цэцэрлэгт усалгаа хийв. Тэр жижиг усны саваар цэцэг бүрт ус хийлээ. Маргааш цэцгүүд илүү сэргэг харагдав.','Nomin watered the garden. She gave each flower water with a small watering can. The next day, the flowers looked fresh.','цэцэг услах','water flowers'),
      (2,'Англи хэл','Муурын зулзага','A Little Kitten','Tom found a small kitten near his house. He gave it clean water and told his family. They helped the kitten find a safe home.','Том гэрийнхээ ойролцоо жижиг муур олжээ. Тэр цэвэр ус өгч, гэрийнхэндээ хэлэв. Тэд мууранд аюулгүй гэр олоход тусалжээ.','аюулгүй гэр','a safe home'),
      (3,'Монгол хэл','Номын аялал','A Journey Through Books','Сурагчид номын сангаас үлгэрийн ном сонгов. Тэд дүрүүдийн тухай ярилцаж, хамгийн сонирхолтой хэсгээ зургаар илэрхийллээ. Ном унших нь шинэ санаа, үг сургадаг.','The pupils chose storybooks from the library. They talked about the characters and drew their favourite scenes. Reading books teaches new ideas and words.','ном унших','reading books'),
      (3,'Англи хэл','Бяцхан зөгий','The Busy Bee','A bee visits flowers to collect nectar. As it moves from flower to flower, pollen can stick to its body. This helps many plants make seeds.','Зөгий бал цуглуулахын тулд цэцэгт очдог. Цэцэг хооронд нисэхэд тоосонцор биед нь наалдаж болно. Энэ нь олон ургамал үр үүсгэхэд тусалдаг.','тоос хүртээхэд туслах','help plants reproduce'),
      (4,'Монгол хэл','Голын эргийн цэвэрлэгээ','Cleaning the Riverbank','Дөрөвдүгээр ангийнхан голын эргээр хог түүв. Багш хогийг ангилан ялгахыг заав. Хүүхдүүд хуванцар, цаасыг тусад нь хийснээр дахин боловсруулах боломж нэмэгдэв.','The fourth graders cleaned the riverbank. Their teacher showed them how to sort rubbish. By separating plastic and paper, the children made recycling easier.','хог ангилах','sort rubbish'),
      (4,'Англи хэл','Цаг агаарын тэмдэглэл','A Weather Journal','Mia recorded the weather for one week. She noticed that cloudy mornings were sometimes followed by sunny afternoons. Her chart helped the class compare each day.','Миа долоо хоногийн турш цаг агаарыг тэмдэглэв. Үүлэрхэг өглөөг заримдаа нартай үдээс хойш дагадагийг анзаарчээ. Түүний хүснэгт ангийнханд өдрүүдийг харьцуулахад туслав.','цаг агаарын хүснэгт','a weather chart'),
      (5,'Монгол хэл','Усны дуслын зам','The Journey of a Water Drop','Нарны илчээр нуурын ус ууршин агаарт дэгдэнэ. Өндөрт хөрөхөд усны уур жижиг дусал болж үүл үүсгэнэ. Дуслууд томорвол бороо болон газарт буцаж ирдэг.','The sun warms lake water and some of it evaporates into the air. Higher up, the vapour cools and forms tiny droplets in clouds. When the droplets grow, they fall as rain.','усны эргэлт','the water cycle'),
      (5,'Англи хэл','Хэмнэлттэй гэр бүл','A Family That Saves Energy','The Lee family turns off lights when leaving a room. They open curtains during the day and use daylight. These small habits reduce wasted electricity.','Лигийн гэр бүл өрөөнөөс гарахдаа гэрлээ унтраадаг. Өдөр хөшгөө нээж, байгалийн гэрэл ашиглана. Эдгээр дадал цахилгаан дэмий зарцуулахаас сэргийлдэг.','цахилгаан хэмнэх','save electricity'),
      (6,'Монгол хэл','Нүүдлийн шувууд','Migrating Birds','Зарим шувуу улирал солигдоход дулаан бүс рүү нүүдэллэдэг. Тэд хоол тэжээл, тохиромжтой амьдрах орчин хайж хол зам туулна. Буцах замаа олоход нар, од болон газрын онцлог тусалдаг гэж судлаачид үздэг.','Some birds migrate to warmer regions when seasons change. They travel long distances in search of food and suitable habitats. Researchers believe the sun, stars, and landmarks help them navigate.','тохиромжтой амьдрах орчин','suitable habitats'),
      (6,'Англи хэл','Спорт ба багаар ажиллах','Sport and Teamwork','A team succeeds when players communicate and respect one another. A good pass may be more useful than an individual attempt to score. Training also teaches patience and responsibility.','Багийн тоглогчид харилцаж, бие биеэ хүндэтгэхэд амжилтад хүрдэг. Гоол оруулах ганцаарчилсан оролдлогоос зөв дамжуулалт илүү хэрэгтэй байж болно. Дасгал сургуулилт тэвчээр, хариуцлага сургадаг.','харилцаа ба хүндлэл','communication and respect'),
      (7,'Монгол хэл','Хотын ногоон байгууламж','Green Spaces in Cities','Хотын цэцэрлэгт хүрээлэн мод, ургамлаар дамжуулан сүүдэр бий болгож, хүмүүс амрах орон зай болдог. Ургамал тоос шороог барихад тусалж, шувуу шавжид амьдрах орчин бүрдүүлнэ. Иймээс ногоон байгууламжийг төлөвлөлтөд тусгах нь хотын амьдрах орчны чанарыг сайжруулдаг.','City parks provide shade and places for people to rest. Plants can trap dust and create habitats for birds and insects. Including green spaces in urban planning can improve the quality of city life.','ногоон байгууламжийн олон талын ач холбогдол','multiple benefits of green spaces'),
      (7,'Англи хэл','Мэдээллийг нягтлах нь','Checking Information','A message shared many times is not necessarily true. Readers should check who created it, when it was published, and whether reliable sources support it. Comparing more than one source can reveal missing context.','Олон удаа түгээгдсэн мэдээлэл заавал үнэн байдаггүй. Уншигчид хэн бүтээсэн, хэзээ нийтэлсэн, найдвартай эх сурвалж дэмжиж байгаа эсэхийг шалгах хэрэгтэй. Хэд хэдэн эх сурвалжийг харьцуулах нь дутуу мэдээллийг илрүүлж болно.','найдвартай эх сурвалж','reliable source'),
      (8,'Монгол хэл','Хуванцрын хэрэглээг бууруулах нь','Reducing Plastic Use','Нэг удаагийн хуванцар сав, уут байгальд удаан задардаг. Дахин ашиглах сав авч явах, даавуун тор хэрэглэх, ангилан ялгах нь хог хаягдлыг бууруулахад тусална. Гэхдээ зөвхөн хэрэглэгчийн сонголт хангалтгүй бөгөөд үйлдвэрлэгч, орон нутгийн байгууллагын хамтын ажиллагаа чухал.','Single-use plastic bottles and bags can remain in the environment for a long time. Carrying a reusable bottle, using cloth bags, and sorting waste can reduce rubbish. Consumer choices matter, but cooperation from businesses and local authorities is also important.','хамтын ажиллагаа','cooperation'),
      (8,'Англи хэл','Дижитал ул мөр','A Digital Footprint','Online actions can leave a digital footprint. Posts, comments, and shared photos may be copied by others even after deletion. Thinking about the audience and protecting personal information are important habits.','Онлайн үйлдэл дижитал ул мөр үлдээж болно. Нийтлэл, сэтгэгдэл, зураг устгасны дараа ч бусдад хуулбарлагдсан байж болно. Хэнд харагдахыг бодож, хувийн мэдээллээ хамгаалах нь чухал дадал юм.','хувийн мэдээллээ хамгаалах','protect personal information'),
      (9,'Монгол хэл','Эх сурвалж ба баримт','Sources and Evidence','Судалгааны ажилд ашигласан мэдээллийн эх сурвалжийг тэмдэглэх нь санааг хэн дэвшүүлснийг ялгахад тусалдаг. Баримт нь шалгаж болох мэдээлэл бол үзэл бодол нь хүний үнэлэлт, байр суурийг илэрхийлдэг. Найдвартай дүгнэлт гаргахын тулд олон эх сурвалжийг харьцуулж, нотолгооны чанарыг үнэлэх шаардлагатай.','Citing sources in research helps readers identify who developed an idea. A fact can be checked, while an opinion expresses a person’s judgement or position. Reliable conclusions require comparing sources and evaluating the quality of evidence.','баримт ба үзэл бодлыг ялгах','distinguish fact from opinion'),
      (9,'Англи хэл','Сэргээгдэх эрчим хүч','Renewable Energy','Solar and wind power generate electricity without burning fossil fuels during operation. Their output depends on sunlight and wind, so storage and improved power networks can help balance supply. A successful energy transition also considers cost, land use, and local needs.','Нар, салхины эрчим хүч ашиглалтын үед чулуужсан түлш шатаахгүйгээр цахилгаан үйлдвэрлэдэг. Үйлдвэрлэл нь нар, салхинаас хамаардаг тул хуримтлуур болон сайжруулсан сүлжээ нийлүүлэлтийг тэнцвэржүүлэхэд тусална. Эрчим хүчний шилжилтэд өртөг, газар ашиглалт, орон нутгийн хэрэгцээг мөн харгалзана.','эрчим хүчний нийлүүлэлтийг тэнцвэржүүлэх','balance energy supply'),
      (10,'Монгол хэл','Хотжилт ба нийтийн орон зай','Urbanisation and Public Space','Хотжилт нь ажлын байр, боловсрол, үйлчилгээний хүртээмжийг нэмэгдүүлж болох ч замын түгжрэл, агаарын бохирдол, орон сууцны эрэлт зэрэг сорилт дагуулдаг. Нийтийн тээвэр, явган хүний зам, хүртээмжтэй цэцэрлэгт хүрээлэнг хамтад нь төлөвлөх нь хотын өсөлтийг илүү тэнцвэртэй болгоно.','Urbanisation can improve access to jobs, education, and services, but it can also bring traffic, air pollution, and housing pressure. Planning public transport, walkways, and accessible parks together can make urban growth more balanced.','хотын өсөлтийг тэнцвэртэй төлөвлөх','plan balanced urban growth'),
      (10,'Англи хэл','Сошиал медиа ба анхаарал','Social Media and Attention','Social platforms are designed to keep users engaged through notifications and personalised feeds. Frequent interruptions can make sustained concentration harder. Setting purposeful limits and choosing specific times to check updates can help users manage attention.','Сошиал платформууд мэдэгдэл, хувийн тохируулгатай мэдээллийн урсгалаар хэрэглэгчийг идэвхтэй байлгахаар бүтээгддэг. Олон тасалдал удаан төвлөрөхөд хүндрэл учруулж болно. Зорилготой хязгаар тогтоож, шинэ мэдээлэл шалгах тодорхой цаг сонгох нь анхаарлаа удирдахад тусална.','анхаарлаа удирдах стратеги','strategies for managing attention'),
      (11,'Монгол хэл','Уур амьсгалын өөрчлөлтийн нөлөө','Impacts of Climate Change','Уур амьсгалын өөрчлөлт нь температурын дундаж өсөлтөөс гадна хур тунадасны хэв маяг, ган, үерийн эрсдэлд нөлөөлдөг. Нөлөө нь бүс нутаг бүрд ялгаатай тул дасан зохицох бодлого орон нутгийн байгаль, эдийн засаг, иргэдийн хэрэгцээнд тулгуурлах ёстой. Эрсдэлийг бууруулахад шинжлэх ухааны мэдээлэл болон олон нийтийн оролцоо чухал.','Climate change affects more than average temperatures; it can alter rainfall patterns and the risks of droughts and floods. Impacts differ by region, so adaptation policies should reflect local environments, economies, and community needs. Scientific information and public participation are important for reducing risk.','орон нутгийн нөхцөлд тохирсон дасан зохицол','locally appropriate adaptation'),
      (11,'Англи хэл','Шүүмжлэлт уншлагын ач холбогдол','Why Critical Reading Matters','Critical reading involves examining an author’s claims, evidence, assumptions, and purpose. Instead of accepting every statement, readers ask whether the evidence is relevant and sufficient. This approach supports independent judgement and more informed decisions.','Шүүмжлэлт уншлага нь зохиогчийн санаа, нотолгоо, далд таамаглал, зорилгыг шинжлэхийг хэлнэ. Уншигч өгүүлбэр бүрийг шууд хүлээн авахын оронд нотолгоо нь хамааралтай, хангалттай эсэхийг асуудаг. Энэ арга бие даасан дүгнэлт, мэдээлэлд суурилсан шийдвэрийг дэмждэг.','нотолгоог үнэлэх','evaluate evidence'),
      (12,'Монгол хэл','Соёлын өв ба үе хоорондын холбоо','Cultural Heritage Across Generations','Соёлын өв нь биет дурсгал төдийгүй хэл, зан заншил, ур чадвар, аман уламжлалыг хамардаг. Өвийг хадгалах нь өнгөрснийг өөрчлөлтгүй үлдээх гэсэн үг биш; харин утга учрыг нь ойлгож, өнөөгийн амьдралтай зохистой холбох үйл явц юм. Залуу үеийн оролцоо өв уламжлалыг амьд хэвээр байлгахад чухал.','Cultural heritage includes not only physical monuments but also language, customs, skills, and oral traditions. Preserving heritage does not mean keeping the past unchanged; it means understanding its meaning and connecting it thoughtfully with present life. Young people play an important role in keeping traditions alive.','өвийг өнөөгийн амьдралтай холбох','connect heritage with present life'),
      (12,'Англи хэл','Хиймэл оюун ухаан ба мэдээллийн ёс зүй','AI and Information Ethics','Artificial intelligence can help people organise information and generate ideas, but its output may contain errors or reflect bias in training data. Users should verify important claims, protect private information, and acknowledge assistance when required. Responsible use combines technological opportunity with human judgement.','Хиймэл оюун ухаан мэдээлэл цэгцлэх, санаа боловсруулахад тусалж болох ч алдаа агуулж, сургалтын өгөгдлийн хазайлтыг тусгаж болно. Хэрэглэгчид чухал мэдээллийг нягталж, хувийн мэдээллээ хамгаалж, шаардлагатай үед тусламж ашигласнаа тэмдэглэх хэрэгтэй. Хариуцлагатай хэрэглээ технологийн боломжийг хүний дүгнэлттэй хослуулдаг.','хүний дүгнэлт ба нягтлал','human judgement and verification'),
    ]
    for grade, subject, tm, te, mn, en, key_mn, key_en in rows:
        if Reading.query.filter_by(title_en=te).first():
            continue
        r=Reading(title_mn=tm,title_en=te,text_mn=mn,text_en=en,grade=str(grade),subject=subject,level='Дунд' if grade<10 else 'Ахисан',language='both')
        db.session.add(r); db.session.flush()
        # Five distinct reading-skill checks, bilingual, with explanations.
        qs=[
          ('Эхийн гол санааг аль нь зөв илэрхийлэх вэ?','Which statement best expresses the main idea?',key_mn+' нь эхийн гол санаатай холбоотой.','The passage focuses on '+key_en+'.'),
          ('Эхэд дурдсан гол мэдээлэл аль нь вэ?','Which detail is stated in the passage?',key_mn,'The passage mentions '+key_en+'.'),
          ('Эхээс ямар дүгнэлт хийж болох вэ?','What can be inferred from the passage?',key_mn+' нь чухал ач холбогдолтой.','The passage suggests that '+key_en+' is important.'),
          ('Эхийн түлхүүр ойлголт аль нь вэ?','Which is a key concept in the passage?',key_mn,'A key concept is '+key_en+'.'),
          ('Зохиогчийн зорилгыг аль нь хамгийн сайн тодорхойлох вэ?','What best describes the author’s purpose?', 'Сэдвийн талаар мэдээлэл өгч, ойлголт бий болгох.','To inform readers and build understanding of the topic.')]
        distract_mn=['Өөр сэдвийн тухай мэдээлэл','Эхэд огт дурдаагүй үйл явдал','Үндэслэлгүй таамаглал']
        distract_en=['Information about an unrelated topic','An event not mentioned in the passage','An unsupported assumption']
        for idx,(pm,pe,exm,exe) in enumerate(qs):
            correct_mn = key_mn if idx in (1,3) else (('Эхийн гол санаа нь '+key_mn+' юм.') if idx==0 else (key_mn+' нь эхийн мэдээллээс урган гарна.' if idx==2 else 'Мэдээлэл өгөх, ойлголт бий болгох.'))
            correct_en = key_en if idx in (1,3) else (('The main idea concerns '+key_en+'.') if idx==0 else ('This follows from the information about '+key_en+'.' if idx==2 else 'To inform and build understanding.'))
            opts_mn=[correct_mn]+distract_mn
            opts_en=[correct_en]+distract_en
            # rotate correct answer position for variety
            pos=idx%4
            if pos==1:
                opts_mn=[distract_mn[0],correct_mn,distract_mn[1],distract_mn[2]]
                opts_en=[distract_en[0],correct_en,distract_en[1],distract_en[2]]
            if pos==2:
                opts_mn=[distract_mn[0],correct_mn,distract_mn[1],distract_mn[2]]
                opts_en=[distract_en[0],correct_en,distract_en[1],distract_en[2]]
            elif pos==3:
                opts_mn=[distract_mn[0],distract_mn[1],correct_mn,distract_mn[2]]
                opts_en=[distract_en[0],distract_en[1],correct_en,distract_en[2]]
            db.session.add(Question(reading_id=r.id,prompt_mn=pm,prompt_en=pe,options_mn='|'.join(opts_mn),options_en='|'.join(opts_en),answer_index=pos,explanation_mn=exm,explanation_en=exe))
    db.session.commit()


with app.app_context():
    db.create_all()
    # Safe additive migration for databases created by earlier READ SMART versions.
    if "subject" not in {c["name"] for c in inspect(db.engine).get_columns("reading")}:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE reading ADD COLUMN subject VARCHAR(30) NOT NULL DEFAULT 'Монгол хэл'"))
    if "is_approved" not in {c["name"] for c in inspect(db.engine).get_columns("user")}:
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE user ADD COLUMN is_approved BOOLEAN NOT NULL DEFAULT TRUE"))
    admin_username = os.environ.get("ADMIN_USERNAME", "").strip().lower()
    admin_password = os.environ.get("ADMIN_PASSWORD", "")
    if admin_username and admin_password and not User.query.filter_by(username=admin_username).first():
        admin = User(username=admin_username, display_name="BU-Smart админ", role="admin", is_approved=True)
        admin.set_password(admin_password)
        db.session.add(admin); db.session.commit()
    seed()
    seed_content_bank()
    seed_all_grades_bank()

if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)),debug=True)
