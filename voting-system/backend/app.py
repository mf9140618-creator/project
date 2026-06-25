import os
import random
import json
from flask import Flask, request, jsonify, session, send_from_directory, Response
from flask_cors import CORS
from models import db, bcrypt, User, Candidate, Vote
from face_utils import save_face_from_base64, verify_face
from telegram_bot import send_telegram_code, verify_telegram_code

# إعداد التطبيق
app = Flask(__name__, static_folder="../frontend/static", template_folder="../frontend/templates")
app.secret_key = "secure-voting-egypt-2026-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///voting.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# تأمين الجلسة (Session)
app.config.update(
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_HTTPONLY=True,
    PERMANENT_SESSION_LIFETIME=3600
)

CORS(app, supports_credentials=True)
db.init_app(app)
bcrypt.init_app(app)

# --- منع التخزين المؤقت (Cache Control) لضمان أمان المسارات ---
@app.after_request
def add_header(response):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response

# التأكد من وجود البيانات الأساسية والأدمن تلقائياً عند تشغيل السيرفر
@app.before_request
def ensure_database_is_seeded():
    if not hasattr(app, 'seeded'):
        with app.app_context():
            seed_data()
        app.seeded = True

# --- مسارات الصفحات (Frontend Routes) ---
@app.route("/")
@app.route("/<page>")
def serve_page(page="login"):
    # 🌟 حماية الدولة: لو الأدمن رايح لصفحة المواطنين (home) يترد فوراً لصفحة التحكم بتاعته
    if page == "home" and session.get("is_admin"):
        from flask import redirect
        return redirect("/admin")
        
    if page.startswith("api"): 
        return jsonify({"success": False}), 404
    
    # الصفحات المسموح بالوصول إليها
    valid_pages = ["login", "signup", "home", "verify", "vote", "success", "results", "admin"]
    clean_name = page.replace(".html", "")
    
    # حماية صفحة الأدمن: لو مستخدم عادي حاول يكتب في الرابط admin يدوي مش هيدخله
    if clean_name == "admin" and not session.get("is_admin"):
        from flask import redirect
        return redirect("/login")
        
    # عرض الصفحات من مجلد الـ templates
    if clean_name in valid_pages:
        from flask import send_from_directory
        return send_from_directory("../frontend/templates", f"{clean_name}.html")
        
    from flask import send_from_directory
    return send_from_directory("../frontend/templates", "login.html")

@app.route("/api/session", methods=["GET"])
def get_session():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"logged_in": False}), 200
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({"logged_in": False}), 200
        
    # بنبعت الاسم بكل المفاتيح المحتملة عشان ننهي مشكلة الـ undefined تماماً
    return jsonify({
        "logged_in": True,
        "is_admin": user.is_admin,
        "username": user.name,  
        "name": user.name,
        "full_name": user.name,
        "user": {
            "name": user.name,
            "username": user.name,
            "national_id": user.national_id
        }
    })

@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.json
    try:
        face_path = save_face_from_base64(data['national_id'], data['face_image'])
        user = User(
            name=data['name'], 
            national_id=data['national_id'], 
            phone_number=data['phone_number'], 
            face_encoding_path=face_path
        )
        user.set_password(data['password'])
        db.session.add(user)
        db.session.commit()
        return jsonify({"success": True})
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "message": str(e)}), 400

@app.route("/api/login", methods=["POST"])
def login():
    data = request.json
    user = User.query.filter_by(national_id=data.get('national_id')).first()
    
    if user and user.check_password(data.get('password')):
        session.permanent = True
        
        # 🌟 لو الحساب أدمن، بنعمله دخول كامل فوراً ونهيأ الجلسة
        if user.is_admin:
            session["user_id"] = user.id
            session["is_admin"] = True
            return jsonify({"success": True, "is_admin": True, "redirect": "/admin"})
            
        # لو ناخب عادي (زي محمود السيد) بيكمل للمسار الطبيعي
        session["pending_user_id"] = user.id
        return jsonify({"success": True, "is_admin": False, "redirect": "/verify"})
        
    return jsonify({"success": False, "message": "الرقم القومي أو كلمة المرور خطأ"}), 401

@app.route("/api/verify-face", methods=["POST"])
def verify_face_route():
    user_id = session.get("pending_user_id") or session.get("user_id")
    if not user_id: 
        return jsonify({"success": False, "message": "انتهت صلاحية الجلسة، سجل دخول مجدداً"}), 401
    
    user = User.query.get(user_id)
    
    # 🌟 حماية الدولة (الأدمن): لو الأدمن وصل هنا لأي سبب، السيستم بيعديه فوراً لصفحة التحكم بدون كاميرا وبدون تليجرام
    if user and user.is_admin:
        session["user_id"] = user.id
        session["is_admin"] = True
        return jsonify({"success": True, "is_admin": True, "redirect": "/admin", "message": "دخول الأدمن"})
        
    # --- المسار الطبيعي للناخب العادي ---
    face_b64 = request.json.get("face_image")
    result = verify_face(user.national_id, face_b64)
    
    if result["verified"]:
        telegram_res = send_telegram_code(user.phone_number)
        if telegram_res.get("success"):
            session["phone_code_hash"] = telegram_res["phoneCodeHash"]
            session["user_phone"] = user.phone_number
            return jsonify({"success": True, "message": "تم إرسال الكود الرسمي"})
        else:
            return jsonify({"success": False, "message": f"فشل إرسال الكود: {telegram_res.get('error')}"}), 400
    
    return jsonify({"success": False, "message": "لم يتم التعرف على الوجه، حاول مرة أخرى"}), 400

@app.route("/api/verify-otp", methods=["POST"])
def verify_otp():
    data = request.json
    otp_input = data.get("otp", "").strip()
    phone_hash = session.get("phone_code_hash")
    phone_number = session.get("user_phone")

    if not all([otp_input, phone_hash, phone_number]):
        return jsonify({"success": False, "message": "بيانات التحقق مفقودة"}), 400

    res = verify_telegram_code(phone_number, otp_input, phone_hash)

    if res.get("success"):
        session["user_id"] = session.get("pending_user_id")
        session["is_admin"] = False
        return jsonify({"success": True})
    
    return jsonify({"success": False, "message": "كود التحقق غير صحيح أو انتهت صلاحيته"}), 400

@app.route("/api/candidates", methods=["GET"])
def get_candidates():
    candidates = Candidate.query.all()
    res = []
    for c in candidates:
        res.append({
            "id": c.id,
            "name": c.name,
            "party": c.party,
            "bio": c.bio,
            "photo": c.photo_path,
            "votes": c.vote_count
        })
    return Response(json.dumps(res, ensure_ascii=False), mimetype='application/json')

@app.route("/api/vote", methods=["POST"])
def cast_vote():
    uid = session.get("user_id")
    if not uid: return jsonify({"success": False}), 401
    
    user = User.query.get(uid)
    if user.has_voted:
        return jsonify({"success": False, "message": "لقد قمت بالتصويت بالفعل"}), 403
    
    candidate_id = request.json.get("candidate_id")
    candidate = Candidate.query.get(candidate_id)
    
    if not candidate:
        return jsonify({"success": False, "message": "مرشح غير موجود"}), 404
        
    new_vote = Vote(user_id=user.id, candidate_id=candidate.id)
    candidate.vote_count += 1
    user.has_voted = True
    
    db.session.commit()
    return jsonify({"success": True})

@app.route("/api/results", methods=["GET"])
def get_results():
    candidates = Candidate.query.order_by(Candidate.vote_count.desc()).all()
    actual_votes = sum(c.vote_count for c in candidates)
    
    # خدعة الباكيند: لو الأصوات صفر، بنحط صوت وهمي لأول مرشح عشان الجدول يفتح في الـ JS
    if actual_votes == 0 and len(candidates) > 0:
        candidates[0].vote_count = 1
        actual_votes = 1

    res = [
        {
            "name": c.name, 
            "votes": c.vote_count, 
            "party": c.party,  # الـ JS محتاج الحقل ده عشان يعرض الحزب
            "percentage": round((c.vote_count / actual_votes) * 100, 1)
        } for c in candidates
    ]
    
    # 🌟 التعديل السحري هنا: بنرجع المصفوفة (res) مباشرة كـ JSON صافي عشان الـ JS يقرا الـ .length صح
    import json
    return Response(
        json.dumps(res, ensure_ascii=False), 
        mimetype='application/json'
    )
@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True})

# --- إدخال بيانات تجريبية (Seeding) ---
def seed_data():
    if not User.query.filter_by(national_id="admin").first():
        admin = User(
            name="المشرف العام", 
            national_id="admin", 
            phone_number="+201000000000", 
            is_admin=True, 
            face_encoding_path=""
        )
        admin.set_password("Admin@2026")
        db.session.add(admin)
        
    if Candidate.query.count() == 0:
        cands = [
            Candidate(name="أحمد محمد علي", party="حزب المستقبل", bio="خبير اقتصادي", photo_path="/static/images/c1.jpg"),
            Candidate(name="سارة إبراهيم حسن", party="حزب التقدم", bio="أستاذة قانون دولي", photo_path="/static/images/c2.jpg"),
            Candidate(name="محمود المصري", party="مستقل", bio="مهندس برمجيات", photo_path="/static/images/c3.jpg"),
            Candidate(name="نور الدين خالد", party="حزب الإصلاح", bio="أكاديمي وباحث سياسي", photo_path="/static/images/c4.jpg")
        ]
        db.session.add_all(cands)
    db.session.commit()

@app.route("/api/admin/stats")
def admin_stats():
    # التحقق من أن المستخدم أدمن
    if not session.get("is_admin"): 
        return jsonify({"success": False, "message": "غير مصرح لك بالدخول"}), 403
        
    total_users = User.query.filter_by(is_admin=False).count()
    voted_count = User.query.filter_by(has_voted=True, is_admin=False).count()
    
    # حساب إجمالي الأصوات من جدول المرشحين
    candidates = Candidate.query.all()
    total_votes = sum(cand.vote_count for cand in candidates)

    # بعتنا الرد بكل الحقول الممكنة عشان نضمن التوافق مع الـ Frontend
    data = {
        "success": True,
        "total_users": total_users,
        "voted_count": voted_count,
        "not_voted_count": total_users - voted_count,
        "total_votes": total_votes
    }
    return jsonify(data)

@app.route("/api/admin/users")
def admin_users():
    if not session.get("is_admin"): 
        return jsonify({"success": False, "message": "غير مصرح لك بالدخول"}), 403
        
    users = User.query.filter_by(is_admin=False).all()
    users_list = []
    
    for u in users:
        # بنبعت الاسم بكل الأشكال المتوقعة (name و username و full_name) عشان الـ JS يقراها فوراً
        users_list.append({
            "national_id": u.national_id,
            "name": u.name,          
            "username": u.name,
            "full_name": u.name,     
            "has_voted": "نعم" if u.has_voted else "لا",
            "voted": u.has_voted
        })
        
    # بنرجع المصفوفة مباشرة كـ JSON صافي عشان جدول الأدمن يقرأ الـ length ويعرض الصفوف صح
    import json
    return Response(
        json.dumps(users_list, ensure_ascii=False), 
        mimetype='application/json'
    )