import os
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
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
    grade=db.Column(db.String(10), default="7")
    def set_password(self,p): self.password_hash=generate_password_hash(p)
    def check_password(self,p): return check_password_hash(self.password_hash,p)

class Reading(db.Model):
    id=db.Column(db.Integer, primary_key=True)
    title_mn=db.Column(db.String(200), nullable=False)
    title_en=db.Column(db.String(200), nullable=False)
    text_mn=db.Column(db.Text, nullable=False)
    text_en=db.Column(db.Text, nullable=False)
    language=db.Column(db.String(10), default="both")
    grade=db.Column(db.String(10), default="7")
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

@app.context_processor
def inject_user():
    return {"current_user": db.session.get(User,session.get("user_id")) if session.get("user_id") else None}

@app.route("/")
def home():
    if session.get("user_id"):
        u=db.session.get(User,session["user_id"])
        return redirect(url_for("teacher" if u.role in ("teacher","admin") else "student"))
    return render_template("home.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        u=User.query.filter_by(username=request.form.get("username","").strip()).first()
        if u and u.check_password(request.form.get("password","")):
            session["user_id"]=u.id
            return redirect(url_for("teacher" if u.role in ("teacher","admin") else "student"))
        flash("Нэвтрэх нэр эсвэл нууц үг буруу байна.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("home"))

@app.route("/student")
@role_required("student")
def student():
    u=db.session.get(User,session["user_id"])
    reads=Reading.query.filter(Reading.grade.in_([u.grade,"all"])).order_by(Reading.id).all()
    attempts=Submission.query.filter_by(user_id=u.id).order_by(Submission.created_at.desc()).all()
    return render_template("student.html", readings=reads, attempts=attempts)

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

@app.route("/teacher")
@role_required("teacher","admin")
def teacher():
    readings=Reading.query.order_by(Reading.id.desc()).all()
    students=User.query.filter_by(role="student").all()
    submissions=Submission.query.order_by(Submission.created_at.desc()).limit(100).all()
    return render_template("teacher.html",readings=readings,students=students,submissions=submissions)

@app.route("/teacher/reading/new", methods=["GET","POST"])
@role_required("teacher","admin")
def new_reading():
    if request.method=="POST":
        r=Reading(title_mn=request.form["title_mn"],title_en=request.form["title_en"],
          text_mn=request.form["text_mn"],text_en=request.form["text_en"],
          grade=request.form["grade"],level=request.form["level"])
        db.session.add(r); db.session.flush()
        for i in range(1,4):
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

with app.app_context(): seed()

if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)),debug=True)
