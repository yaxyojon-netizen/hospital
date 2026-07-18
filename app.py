import os
import sqlite3
import hashlib
import secrets
import json
import re
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import (
    Flask, request, jsonify, render_template, redirect, url_for,
    session, flash, g, abort, make_response
)
app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(32)
app.config['DATABASE'] = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'hospital.db')
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=2)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Upload papkasini yaratish
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

def get_db():
    """SQLite bazasiga ulanishni qaytaradi (har bir request uchun alohida)."""
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA journal_mode = WAL")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    """Request tugagach bazani yopadi."""
    db = g.pop('db', None)
    if db is not None:
        db.close()


def query_db(query, args=(), one=False):
    """SQL so'rovni bajaradi va natijani qaytaradi."""
    cur = get_db().execute(query, args)
    rv = cur.fetchall()
    cur.close()
    return (rv[0] if rv else None) if one else rv


def execute_db(query, args=()):
    """INSERT/UPDATE/DELETE so'rovlarini bajaradi va oxirgi ID ni qaytaradi."""
    db = get_db()
    cur = db.execute(query, args)
    db.commit()
    return cur.lastrowid

def sanitize_input(value):
    """Kiritilgan matnni tozalaydi (XSS himoya)."""
    if value is None:
        return ''
    value = str(value)
    value = value.replace('<', '&lt;').replace('>', '&gt;')
    value = value.replace('"', '&quot;').replace("'", '&#39;')
    return value.strip()


def validate_email(email):
    """Email formatini tekshiradi."""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None


def validate_password(password):
    """Parol kuchini tekshiradi (kamida 6 belgi)."""
    return password and len(password) >= 6


def generate_csrf_token():
    """CSRF token yaratadi."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


def verify_csrf_token(token):
    """CSRF tokenni tekshiradi."""
    return token == session.get('csrf_token')


app.jinja_env.globals['csrf_token'] = generate_csrf_token

def login_required_admin(f):
    """Admin uchun login tekshiruvi."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('user_type') != 'admin':
            return jsonify({'success': False, 'message': 'Admin huquqi kerak'}), 403
        return f(*args, **kwargs)
    return decorated


def login_required_doctor(f):
    """Doctor uchun login tekshiruvi."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('user_type') != 'doctor':
            return jsonify({'success': False, 'message': 'Doctor huquqi kerak'}), 403
        return f(*args, **kwargs)
    return decorated


def login_required_patient(f):
    """Patient uchun login tekshiruvi."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('user_type') != 'patient':
            return jsonify({'success': False, 'message': 'Patient huquqi kerak'}), 403
        return f(*args, **kwargs)
    return decorated


def login_required_any(f):
    """Har qanday foydalanuvchi uchun login tekshiruvi."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('user_id'):
            return jsonify({'success': False, 'message': 'Login kerak'}), 401
        return f(*args, **kwargs)
    return decorated



def init_database():
    """Barcha jadvallarni yaratadi va sample ma'lumotlarni qo'shadi."""
    db = sqlite3.connect(app.config['DATABASE'])
    db.execute("PRAGMA foreign_keys = ON")
    
    db.execute('''
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            phone TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
  
    db.execute('''
        CREATE TABLE IF NOT EXISTS departments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            icon TEXT,
            head_doctor_id INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (head_doctor_id) REFERENCES doctors(id) ON DELETE SET NULL
        )
    ''')

    db.execute('''
        CREATE TABLE IF NOT EXISTS doctors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            phone TEXT,
            specialization TEXT,
            department_id INTEGER,
            experience_years INTEGER DEFAULT 0,
            qualification TEXT,
            bio TEXT,
            photo TEXT,
            consultation_fee REAL DEFAULT 0,
            working_hours TEXT,
            available INTEGER DEFAULT 1,
            rating REAL DEFAULT 5.0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (department_id) REFERENCES departments(id) ON DELETE SET NULL
        )
    ''')
   
    db.execute('''
        CREATE TABLE IF NOT EXISTS patients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            phone TEXT,
            age INTEGER,
            gender TEXT,
            address TEXT,
            blood_group TEXT,
            medical_history TEXT,
            photo TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    db.execute('''
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            doctor_id INTEGER NOT NULL,
            appointment_date TEXT NOT NULL,
            appointment_time TEXT NOT NULL,
            reason TEXT,
            status TEXT DEFAULT 'pending',
            notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
            FOREIGN KEY (doctor_id) REFERENCES doctors(id) ON DELETE CASCADE
        )
    ''')
    
    db.execute('''
        CREATE TABLE IF NOT EXISTS prescriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            doctor_id INTEGER NOT NULL,
            appointment_id INTEGER,
            diagnosis TEXT,
            medicines TEXT,
            dosage TEXT,
            instructions TEXT,
            follow_up_date TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
            FOREIGN KEY (doctor_id) REFERENCES doctors(id) ON DELETE CASCADE,
            FOREIGN KEY (appointment_id) REFERENCES appointments(id) ON DELETE SET NULL
        )
    ''')

    db.execute('''
        CREATE TABLE IF NOT EXISTS laboratory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            doctor_id INTEGER NOT NULL,
            test_name TEXT NOT NULL,
            test_type TEXT,
            result TEXT,
            report_file TEXT,
            status TEXT DEFAULT 'pending',
            notes TEXT,
            test_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
            FOREIGN KEY (doctor_id) REFERENCES doctors(id) ON DELETE CASCADE
        )
    ''')

    db.execute('''
        CREATE TABLE IF NOT EXISTS pharmacy (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            medicine_name TEXT NOT NULL,
            category TEXT,
            manufacturer TEXT,
            price REAL DEFAULT 0,
            stock INTEGER DEFAULT 0,
            description TEXT,
            expiry_date TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
  
    db.execute('''
        CREATE TABLE IF NOT EXISTS blog (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT,
            author TEXT,
            image TEXT,
            category TEXT,
            views INTEGER DEFAULT 0,
            published INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    db.execute('''
        CREATE TABLE IF NOT EXISTS news (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT,
            image TEXT,
            author TEXT,
            published INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    db.execute('''
        CREATE TABLE IF NOT EXISTS gallery (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            image TEXT NOT NULL,
            category TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    db.execute('''
        CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            icon TEXT,
            price REAL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    db.execute('''
        CREATE TABLE IF NOT EXISTS testimonials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_name TEXT NOT NULL,
            patient_photo TEXT,
            rating INTEGER DEFAULT 5,
            message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
 
    db.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT,
            subject TEXT,
            message TEXT NOT NULL,
            status TEXT DEFAULT 'new',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    db.execute('''
        CREATE TABLE IF NOT EXISTS emergency_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            location TEXT,
            condition TEXT,
            status TEXT DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # -------------------------------------------------------------------------
    # SETTINGS TABLE
    # -------------------------------------------------------------------------
    db.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT UNIQUE NOT NULL,
            value TEXT
        )
    ''')
    
    # -------------------------------------------------------------------------
    # NOTIFICATIONS TABLE
    # -------------------------------------------------------------------------
    db.execute('''
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            user_type TEXT NOT NULL,
            title TEXT NOT NULL,
            message TEXT,
            is_read INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    db.commit()
    
    # =========================================================================
    # SAMPLE DATA INSERTION
    # =========================================================================
    
    # Default Admin
    admin_exists = db.execute("SELECT COUNT(*) FROM admins WHERE email = ?", 
                              ('admin@hospital.com',)).fetchone()[0]
    if admin_exists == 0:
        db.execute('''
            INSERT INTO admins (full_name, email, password, phone)
            VALUES (?, ?, ?, ?)
        ''', (
            'Super Admin',
            'admin@hospital.com',
            generate_password_hash('Admin@123'),
            '+998901234567'
        ))
    
    # Sample Departments
    dept_count = db.execute("SELECT COUNT(*) FROM departments").fetchone()[0]
    if dept_count == 0:
        departments = [
            ('Kardiologiya', 'Yurak-qon tomir kasalliklari bo\'limi', '❤️'),
            ('Nevrologiya', 'Asab tizimi kasalliklari bo\'limi', '🧠'),
            ('Pediatriya', 'Bolalar kasalliklari bo\'limi', '👶'),
            ('Ortopediya', 'Suyak va bo\'g\'im kasalliklari', '🦴'),
            ('Dermatologiya', 'Teri kasalliklari bo\'limi', '🧴'),
            ('Oftalmologiya', 'Ko\'z kasalliklari bo\'limi', '👁️'),
            ('Stomatologiya', 'Tish kasalliklari bo\'limi', '🦷'),
            ('Ginekologiya', 'Ayollar salomatligi bo\'limi', '🌸'),
            ('Urologiya', 'Siydik tizimi kasalliklari', '🔬'),
            ('Onkologiya', 'Saraton kasalliklari bo\'limi', '🎗️'),
        ]
        db.executemany('''
            INSERT INTO departments (name, description, icon)
            VALUES (?, ?, ?)
        ''', departments)
    
    # Sample Doctors
    doctor_count = db.execute("SELECT COUNT(*) FROM doctors").fetchone()[0]
    if doctor_count == 0:
        doctors = [
            ('Dr. Ali Karimov', 'ali@hospital.com', 'Kardiolog', 1, 15, 
             'MD, PhD', '20 yillik tajribaga ega yuqori malakali kardiolog',
             150000, '09:00-17:00', 1, 4.9),
            ('Dr. Madina Yusupova', 'madina@hospital.com', 'Nevrolog', 2, 12,
             'MD', 'Asab tizimi mutaxassisi', 120000, '10:00-18:00', 1, 4.8),
            ('Dr. Jasur Toshmatov', 'jasur@hospital.com', 'Pediatr', 3, 10,
             'MD, FAAP', 'Bolalar shifokori', 100000, '08:00-16:00', 1, 5.0),
            ('Dr. Nilufar Rahimova', 'nilufar@hospital.com', 'Ortoped', 4, 8,
             'MD', 'Suyak va bo\'g\'im jarrohi', 130000, '09:00-17:00', 1, 4.7),
            ('Dr. Sherzod Aliyev', 'sherzod@hospital.com', 'Dermatolog', 5, 7,
             'MD', 'Teri kasalliklari mutaxassisi', 90000, '10:00-18:00', 1, 4.6),
            ('Dr. Gulnoza Saidova', 'gulnoza@hospital.com', 'Oftalmolog', 6, 11,
             'MD, PhD', 'Ko\'z jarrohi', 140000, '09:00-17:00', 1, 4.9),
        ]
        for d in doctors:
            db.execute('''
                INSERT INTO doctors 
                (full_name, email, password, specialization, department_id, 
                 experience_years, qualification, bio, consultation_fee, 
                 working_hours, available, rating)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (d[0], d[1], generate_password_hash('Doctor@123'), 
                  d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10]))
    
    # Sample Services
    service_count = db.execute("SELECT COUNT(*) FROM services").fetchone()[0]
    if service_count == 0:
        services = [
            ('Umumiy Tekshiruv', 'To\'liq tibbiy tekshiruv', '🩺', 50000),
            ('Laboratoriya Testlari', 'Barcha turdagi tahlillar', '🧪', 30000),
            ('Rentgen', 'Raqamli rentgen xizmati', '📷', 80000),
            ('MRT', 'Magnit-rezonans tomografiya', '🔬', 300000),
            ('CT Scan', 'Kompyuter tomografiya', '💻', 250000),
            ('Ultratovush (UZI)', 'Ultratovush tekshiruvi', '📡', 70000),
            ('Jarrohlik', 'Yuqori malakali jarrohlik xizmatlari', '⚕️', 1000000),
            ('Tez Yordam', '24/7 tez yordam xizmati', '🚑', 0),
        ]
        db.executemany('''
            INSERT INTO services (name, description, icon, price)
            VALUES (?, ?, ?, ?)
        ''', services)
    
    # Sample Blog Posts
    blog_count = db.execute("SELECT COUNT(*) FROM blog").fetchone()[0]
    if blog_count == 0:
        blogs = [
            ('Yurak salomatligini qanday saqlash kerak?',
             'Yurak-qon tomir kasalliklari dunyo bo\'ylab eng ko\'p o\'limga sabab bo\'ladi. To\'g\'ri ovqatlanish, muntazam jismoniy faoliyat va stressni boshqarish yurak salomatligi uchun juda muhimdir.',
             'Dr. Ali Karimov', 'Kardiologiya', 125),
            ('Bolalarda immunitetni oshirish yo\'llari',
             'Bolalar immunitetini mustahkamlash uchun to\'g\'ri ovqatlanish, yetarli uyqu, toza havo va emlashlar muhim ahamiyatga ega.',
             'Dr. Jasur Toshmatov', 'Pediatriya', 98),
            ('Zamonaviy tibbiyotda yangiliklar',
             '2026 yilda tibbiyot sohasida ko\'plab yangi texnologiyalar joriy etildi. Sun\'iy intellekt va robot jarrohlik tizimlari kasalliklarni ertaroq aniqlashga yordam bermoqda.',
             'Admin', 'Yangiliklar', 210),
        ]
        db.executemany('''
            INSERT INTO blog (title, content, author, category, views)
            VALUES (?, ?, ?, ?, ?)
        ''', blogs)
    
    # Sample Testimonials
    testimonial_count = db.execute("SELECT COUNT(*) FROM testimonials").fetchone()[0]
    if testimonial_count == 0:
        testimonials = [
            ('Alisher Valiyev', 5, 'Ajoyib shifoxona! Shifokorlar juda professional va mehribon. Davolanishdan mamnunman.'),
            ('Dilnoza Karimova', 5, 'Bolamni shu yerga olib keldim. Pediatr shifokor juda yaxshi munosabatda bo\'ldi. Rahmat!'),
            ('Bobur Tursunov', 4, 'Zamonaviy uskunalar va professional xizmat. Tavsiya qilaman.'),
        ]
        db.executemany('''
            INSERT INTO testimonials (patient_name, rating, message)
            VALUES (?, ?, ?)
        ''', testimonials)
    
    # Default Settings
    settings_count = db.execute("SELECT COUNT(*) FROM settings").fetchone()[0]
    if settings_count == 0:
        default_settings = [
            ('hospital_name', 'Premium Hospital'),
            ('hospital_email', 'info@premiumhospital.com'),
            ('hospital_phone', '+998901234567'),
            ('hospital_address', 'Toshkent sh., Amir Temur ko\'chasi, 100-uy'),
            ('working_hours', 'Dushanba-Yakshanba: 24/7'),
            ('emergency_phone', '+998901111111'),
        ]
        db.executemany('''
            INSERT INTO settings (key, value) VALUES (?, ?)
        ''', default_settings)
    
    db.commit()
    db.close()
    print("✅ Database muvaffaqiyatli yaratildi va sample ma'lumotlar qo'shildi!")


# =============================================================================
# CONTEXT PROCESSORS
# =============================================================================
@app.context_processor
def inject_globals():
    """Barcha shablonlarga global o'zgaruvchilarni qo'shadi."""
    settings = {}
    try:
        rows = query_db("SELECT key, value FROM settings")
        for row in rows:
            settings[row['key']] = row['value']
    except Exception:
        pass
    
    return dict(
        settings=settings,
        current_user={
            'id': session.get('user_id'),
            'type': session.get('user_type'),
            'name': session.get('user_name'),
            'email': session.get('user_email')
        },
        csrf_token=generate_csrf_token()
    )


# =============================================================================
# MAIN ROUTES
# =============================================================================
@app.route('/')
def index():
    """Asosiy sahifa - barcha sahifalar bitta HTML ichida."""
    return render_template('index.html')


@app.route('/api/settings')
def get_settings():
    """Sozlamalarni olish API."""
    settings = {}
    rows = query_db("SELECT key, value FROM settings")
    for row in rows:
        settings[row['key']] = row['value']
    return jsonify({'success': True, 'settings': settings})


# =============================================================================
# AUTHENTICATION ROUTES
# =============================================================================
@app.route('/api/auth/register', methods=['POST'])
def register_patient():
    """Patient ro'yxatdan o'tishi."""
    data = request.get_json() or {}
    
    full_name = sanitize_input(data.get('full_name'))
    email = sanitize_input(data.get('email'))
    password = data.get('password', '')
    phone = sanitize_input(data.get('phone'))
    age = data.get('age')
    gender = sanitize_input(data.get('gender'))
    
    # Validatsiya
    if not full_name or not email or not password:
        return jsonify({'success': False, 'message': 'Barcha majburiy maydonlarni to\'ldiring'})
    
    if not validate_email(email):
        return jsonify({'success': False, 'message': 'Noto\'g\'ri email formati'})
    
    if not validate_password(password):
        return jsonify({'success': False, 'message': 'Parol kamida 6 ta belgidan iborat bo\'lishi kerak'})
    
    # Email tekshiruvi
    existing = query_db("SELECT id FROM patients WHERE email = ?", (email,), one=True)
    if existing:
        return jsonify({'success': False, 'message': 'Bu email allaqachon ro\'yxatdan o\'tgan'})
    
    # Patient yaratish
    patient_id = execute_db('''
        INSERT INTO patients (full_name, email, password, phone, age, gender)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (full_name, email, generate_password_hash(password), phone, age, gender))
    
    # Session ga saqlash
    session.permanent = True
    session['user_id'] = patient_id
    session['user_type'] = 'patient'
    session['user_name'] = full_name
    session['user_email'] = email
    
    return jsonify({
        'success': True,
        'message': 'Muvaffaqiyatli ro\'yxatdan o\'tdingiz!',
        'user': {
            'id': patient_id,
            'name': full_name,
            'type': 'patient'
        }
    })


@app.route('/api/auth/login', methods=['POST'])
def login():
    """Foydalanuvchi kirishi (admin, doctor, patient)."""
    data = request.get_json() or {}
    
    email = sanitize_input(data.get('email'))
    password = data.get('password', '')
    user_type = sanitize_input(data.get('user_type', 'patient'))
    
    if not email or not password:
        return jsonify({'success': False, 'message': 'Email va parolni kiriting'})
    
    user = None
    table = None
    
    if user_type == 'admin':
        table = 'admins'
        user = query_db("SELECT * FROM admins WHERE email = ?", (email,), one=True)
    elif user_type == 'doctor':
        table = 'doctors'
        user = query_db("SELECT * FROM doctors WHERE email = ?", (email,), one=True)
    else:
        table = 'patients'
        user = query_db("SELECT * FROM patients WHERE email = ?", (email,), one=True)
    
    if not user or not check_password_hash(user['password'], password):
        return jsonify({'success': False, 'message': 'Email yoki parol noto\'g\'ri'})
    
    # Session ga saqlash
    session.permanent = True
    session['user_id'] = user['id']
    session['user_type'] = user_type
    session['user_name'] = user['full_name']
    session['user_email'] = user['email']
    
    return jsonify({
        'success': True,
        'message': 'Muvaffaqiyatli kirdingiz!',
        'user': {
            'id': user['id'],
            'name': user['full_name'],
            'type': user_type,
            'email': user['email']
        }
    })


@app.route('/api/auth/logout', methods=['POST'])
def logout():
    """Foydalanuvchi chiqishi."""
    session.clear()
    return jsonify({'success': True, 'message': 'Muvaffaqiyatli chiqdingiz'})


@app.route('/api/auth/me')
def get_current_user():
    """Joriy foydalanuvchi ma'lumotlarini qaytaradi."""
    if not session.get('user_id'):
        return jsonify({'success': False, 'message': 'Login qilmagan'}), 401
    
    user_type = session.get('user_type')
    user_id = session.get('user_id')
    
    if user_type == 'admin':
        user = query_db("SELECT id, full_name, email, phone, created_at FROM admins WHERE id = ?", 
                        (user_id,), one=True)
    elif user_type == 'doctor':
        user = query_db('''
            SELECT id, full_name, email, phone, specialization, department_id, 
                   experience_years, qualification, bio, photo, consultation_fee, 
                   working_hours, available, rating, created_at 
            FROM doctors WHERE id = ?
        ''', (user_id,), one=True)
    else:
        user = query_db('''
            SELECT id, full_name, email, phone, age, gender, address, 
                   blood_group, medical_history, photo, created_at 
            FROM patients WHERE id = ?
        ''', (user_id,), one=True)
    
    if not user:
        session.clear()
        return jsonify({'success': False, 'message': 'Foydalanuvchi topilmadi'}), 404
    
    return jsonify({
        'success': True,
        'user': dict(user),
        'type': user_type
    })


@app.route('/api/auth/forgot-password', methods=['POST'])
def forgot_password():
    """Parolni unutgan foydalanuvchi uchun (simulyatsiya)."""
    data = request.get_json() or {}
    email = sanitize_input(data.get('email'))
    
    if not email or not validate_email(email):
        return jsonify({'success': False, 'message': 'Noto\'g\'ri email'})
    
    # Har qanday holatda ham muvaffaqiyat xabarini qaytaramiz (xavfsizlik uchun)
    return jsonify({
        'success': True,
        'message': 'Agar bu email ro\'yxatdan o\'tgan bo\'lsa, parolni tiklash havolasi yuborildi'
    })


@app.route('/api/auth/change-password', methods=['POST'])
@login_required_any
def change_password():
    """Parolni o'zgartirish."""
    data = request.get_json() or {}
    old_password = data.get('old_password', '')
    new_password = data.get('new_password', '')
    
    if not validate_password(new_password):
        return jsonify({'success': False, 'message': 'Yangi parol kamida 6 belgidan iborat bo\'lishi kerak'})
    
    user_type = session.get('user_type')
    user_id = session.get('user_id')
    
    table_map = {'admin': 'admins', 'doctor': 'doctors', 'patient': 'patients'}
    table = table_map.get(user_type)
    
    user = query_db(f"SELECT password FROM {table} WHERE id = ?", (user_id,), one=True)
    
    if not check_password_hash(user['password'], old_password):
        return jsonify({'success': False, 'message': 'Eski parol noto\'g\'ri'})
    
    execute_db(f"UPDATE {table} SET password = ? WHERE id = ?", 
               (generate_password_hash(new_password), user_id))
    
    return jsonify({'success': True, 'message': 'Parol muvaffaqiyatli o\'zgartirildi'})


# =============================================================================
# DEPARTMENTS ROUTES
# =============================================================================
@app.route('/api/departments')
def get_departments():
    """Barcha bo'limlarni olish."""
    search = request.args.get('search', '')
    
    if search:
        rows = query_db('''
            SELECT d.*, COUNT(doc.id) as doctor_count 
            FROM departments d 
            LEFT JOIN doctors doc ON doc.department_id = d.id
            WHERE d.name LIKE ?
            GROUP BY d.id
        ''', (f'%{search}%',))
    else:
        rows = query_db('''
            SELECT d.*, COUNT(doc.id) as doctor_count 
            FROM departments d 
            LEFT JOIN doctors doc ON doc.department_id = d.id
            GROUP BY d.id
        ''')
    
    return jsonify({'success': True, 'departments': [dict(r) for r in rows]})


@app.route('/api/departments/<int:id>')
def get_department(id):
    """Bitta bo'limni olish."""
    dept = query_db("SELECT * FROM departments WHERE id = ?", (id,), one=True)
    if not dept:
        return jsonify({'success': False, 'message': 'Bo\'lim topilmadi'}), 404
    return jsonify({'success': True, 'department': dict(dept)})


@app.route('/api/admin/departments', methods=['POST'])
@login_required_admin
def create_department():
    """Yangi bo'lim yaratish."""
    data = request.get_json() or {}
    name = sanitize_input(data.get('name'))
    description = sanitize_input(data.get('description'))
    icon = sanitize_input(data.get('icon', '🏥'))
    
    if not name:
        return jsonify({'success': False, 'message': 'Bo\'lim nomi majburiy'})
    
    dept_id = execute_db('''
        INSERT INTO departments (name, description, icon) VALUES (?, ?, ?)
    ''', (name, description, icon))
    
    return jsonify({'success': True, 'message': 'Bo\'lim yaratildi', 'id': dept_id})


@app.route('/api/admin/departments/<int:id>', methods=['PUT'])
@login_required_admin
def update_department(id):
    """Bo'limni yangilash."""
    data = request.get_json() or {}
    name = sanitize_input(data.get('name'))
    description = sanitize_input(data.get('description'))
    icon = sanitize_input(data.get('icon'))
    
    execute_db('''
        UPDATE departments SET name = ?, description = ?, icon = ? WHERE id = ?
    ''', (name, description, icon, id))
    
    return jsonify({'success': True, 'message': 'Bo\'lim yangilandi'})


@app.route('/api/admin/departments/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_department(id):
    """Bo'limni o'chirish."""
    execute_db("DELETE FROM departments WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Bo\'lim o\'chirildi'})


# =============================================================================
# DOCTORS ROUTES
# =============================================================================
@app.route('/api/doctors')
def get_doctors():
    """Barcha shifokorlarni olish."""
    search = request.args.get('search', '')
    department_id = request.args.get('department_id')
    
    query = '''
        SELECT d.*, dep.name as department_name 
        FROM doctors d 
        LEFT JOIN departments dep ON d.department_id = dep.id
        WHERE 1=1
    '''
    params = []
    
    if search:
        query += " AND (d.full_name LIKE ? OR d.specialization LIKE ?)"
        params.extend([f'%{search}%', f'%{search}%'])
    
    if department_id:
        query += " AND d.department_id = ?"
        params.append(department_id)
    
    rows = query_db(query, params)
    return jsonify({'success': True, 'doctors': [dict(r) for r in rows]})


@app.route('/api/doctors/<int:id>')
def get_doctor(id):
    """Bitta shifokorni olish."""
    doctor = query_db('''
        SELECT d.*, dep.name as department_name 
        FROM doctors d 
        LEFT JOIN departments dep ON d.department_id = dep.id
        WHERE d.id = ?
    ''', (id,), one=True)
    
    if not doctor:
        return jsonify({'success': False, 'message': 'Shifokor topilmadi'}), 404
    
    return jsonify({'success': True, 'doctor': dict(doctor)})


@app.route('/api/admin/doctors', methods=['POST'])
@login_required_admin
def create_doctor():
    """Yangi shifokor yaratish."""
    data = request.get_json() or {}
    
    full_name = sanitize_input(data.get('full_name'))
    email = sanitize_input(data.get('email'))
    password = data.get('password', 'Doctor@123')
    phone = sanitize_input(data.get('phone'))
    specialization = sanitize_input(data.get('specialization'))
    department_id = data.get('department_id')
    experience = data.get('experience_years', 0)
    qualification = sanitize_input(data.get('qualification'))
    bio = sanitize_input(data.get('bio'))
    fee = data.get('consultation_fee', 0)
    working_hours = sanitize_input(data.get('working_hours'))
    
    if not full_name or not email:
        return jsonify({'success': False, 'message': 'Ism va email majburiy'})
    
    if not validate_email(email):
        return jsonify({'success': False, 'message': 'Noto\'g\'ri email'})
    
    existing = query_db("SELECT id FROM doctors WHERE email = ?", (email,), one=True)
    if existing:
        return jsonify({'success': False, 'message': 'Bu email allaqachon mavjud'})
    
    doctor_id = execute_db('''
        INSERT INTO doctors 
        (full_name, email, password, phone, specialization, department_id, 
         experience_years, qualification, bio, consultation_fee, working_hours)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (full_name, email, generate_password_hash(password), phone, specialization,
          department_id, experience, qualification, bio, fee, working_hours))
    
    return jsonify({'success': True, 'message': 'Shifokor yaratildi', 'id': doctor_id})


@app.route('/api/admin/doctors/<int:id>', methods=['PUT'])
@login_required_admin
def update_doctor(id):
    """Shifokorni yangilash."""
    data = request.get_json() or {}
    
    fields = []
    params = []
    
    for field in ['full_name', 'phone', 'specialization', 'department_id', 
                  'experience_years', 'qualification', 'bio', 'consultation_fee', 
                  'working_hours', 'available']:
        if field in data:
            fields.append(f"{field} = ?")
            params.append(data[field])
    
    if 'email' in data:
        email = sanitize_input(data['email'])
        if not validate_email(email):
            return jsonify({'success': False, 'message': 'Noto\'g\'ri email'})
        fields.append("email = ?")
        params.append(email)
    
    if 'password' in data and data['password']:
        fields.append("password = ?")
        params.append(generate_password_hash(data['password']))
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE doctors SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Shifokor yangilandi'})


@app.route('/api/admin/doctors/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_doctor(id):
    """Shifokorni o'chirish."""
    execute_db("DELETE FROM doctors WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Shifokor o\'chirildi'})


# =============================================================================
# PATIENTS ROUTES
# =============================================================================
@app.route('/api/admin/patients')
@login_required_admin
def get_all_patients():
    """Barcha bemorlar ro'yxati (admin uchun)."""
    rows = query_db("SELECT * FROM patients ORDER BY created_at DESC")
    return jsonify({'success': True, 'patients': [dict(r) for r in rows]})


@app.route('/api/admin/patients/<int:id>')
@login_required_admin
def get_patient(id):
    """Bitta bemorni olish."""
    patient = query_db("SELECT * FROM patients WHERE id = ?", (id,), one=True)
    if not patient:
        return jsonify({'success': False, 'message': 'Bemor topilmadi'}), 404
    return jsonify({'success': True, 'patient': dict(patient)})


@app.route('/api/admin/patients/<int:id>', methods=['PUT'])
@login_required_admin
def update_patient(id):
    """Bemorni yangilash."""
    data = request.get_json() or {}
    
    fields = []
    params = []
    
    for field in ['full_name', 'phone', 'age', 'gender', 'address', 
                  'blood_group', 'medical_history']:
        if field in data:
            fields.append(f"{field} = ?")
            params.append(data[field])
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE patients SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Bemor yangilandi'})


@app.route('/api/admin/patients/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_patient(id):
    """Bemorni o'chirish."""
    execute_db("DELETE FROM patients WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Bemor o\'chirildi'})


@app.route('/api/patient/profile', methods=['PUT'])
@login_required_patient
def update_patient_profile():
    """Patient o'z profilini yangilaydi."""
    data = request.get_json() or {}
    patient_id = session.get('user_id')
    
    fields = []
    params = []
    
    for field in ['phone', 'age', 'gender', 'address', 'blood_group']:
        if field in data:
            fields.append(f"{field} = ?")
            params.append(data[field])
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(patient_id)
    execute_db(f"UPDATE patients SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Profil yangilandi'})


# =============================================================================
# APPOINTMENTS ROUTES
# =============================================================================
@app.route('/api/appointments', methods=['POST'])
@login_required_patient
def create_appointment():
    """Patient qabulga yoziladi."""
    data = request.get_json() or {}
    patient_id = session.get('user_id')
    
    doctor_id = data.get('doctor_id')
    appointment_date = sanitize_input(data.get('appointment_date'))
    appointment_time = sanitize_input(data.get('appointment_time'))
    reason = sanitize_input(data.get('reason'))
    
    if not doctor_id or not appointment_date or not appointment_time:
        return jsonify({'success': False, 'message': 'Barcha majburiy maydonlarni to\'ldiring'})
    
    # Shifokor mavjudligini tekshirish
    doctor = query_db("SELECT id, available FROM doctors WHERE id = ?", (doctor_id,), one=True)
    if not doctor:
        return jsonify({'success': False, 'message': 'Shifokor topilmadi'})
    
    if not doctor['available']:
        return jsonify({'success': False, 'message': 'Bu shifokor hozir mavjud emas'})
    
    appointment_id = execute_db('''
        INSERT INTO appointments (patient_id, doctor_id, appointment_date, appointment_time, reason, status)
        VALUES (?, ?, ?, ?, ?, 'pending')
    ''', (patient_id, doctor_id, appointment_date, appointment_time, reason))
    
    # Shifokorga bildirishnoma
    execute_db('''
        INSERT INTO notifications (user_id, user_type, title, message)
        VALUES (?, 'doctor', 'Yangi qabul', 'Sizga yangi qabul buyurtma qilindi')
    ''', (doctor_id,))
    
    return jsonify({
        'success': True, 
        'message': 'Qabul muvaffaqiyatli buyurtma qilindi!',
        'id': appointment_id
    })


@app.route('/api/appointments')
@login_required_any
def get_appointments():
    """Foydalanuvchining qabullarini olish."""
    user_type = session.get('user_type')
    user_id = session.get('user_id')
    
    if user_type == 'patient':
        rows = query_db('''
            SELECT a.*, d.full_name as doctor_name, d.specialization,
                   dep.name as department_name
            FROM appointments a
            JOIN doctors d ON a.doctor_id = d.id
            LEFT JOIN departments dep ON d.department_id = dep.id
            WHERE a.patient_id = ?
            ORDER BY a.appointment_date DESC, a.appointment_time DESC
        ''', (user_id,))
    elif user_type == 'doctor':
        rows = query_db('''
            SELECT a.*, p.full_name as patient_name, p.phone as patient_phone,
                   p.age as patient_age, p.gender as patient_gender
            FROM appointments a
            JOIN patients p ON a.patient_id = p.id
            WHERE a.doctor_id = ?
            ORDER BY a.appointment_date DESC, a.appointment_time DESC
        ''', (user_id,))
    else:
        rows = query_db('''
            SELECT a.*, p.full_name as patient_name, d.full_name as doctor_name,
                   dep.name as department_name
            FROM appointments a
            JOIN patients p ON a.patient_id = p.id
            JOIN doctors d ON a.doctor_id = d.id
            LEFT JOIN departments dep ON d.department_id = dep.id
            ORDER BY a.appointment_date DESC
        ''')
    
    return jsonify({'success': True, 'appointments': [dict(r) for r in rows]})


@app.route('/api/appointments/<int:id>', methods=['PUT'])
@login_required_any
def update_appointment(id):
    """Qabulni yangilash (status yoki notes)."""
    data = request.get_json() or {}
    user_type = session.get('user_type')
    user_id = session.get('user_id')
    
    appointment = query_db("SELECT * FROM appointments WHERE id = ?", (id,), one=True)
    if not appointment:
        return jsonify({'success': False, 'message': 'Qabul topilmadi'}), 404
    
    # Bemor faqat o'z qabulini bekor qilishi mumkin
    if user_type == 'patient' and appointment['patient_id'] != user_id:
        return jsonify({'success': False, 'message': 'Ruxsat yo\'q'}), 403
    
    # Doctor faqat o'z qabulini yangilashi mumkin
    if user_type == 'doctor' and appointment['doctor_id'] != user_id:
        return jsonify({'success': False, 'message': 'Ruxsat yo\'q'}), 403
    
    fields = []
    params = []
    
    if 'status' in data and user_type in ['doctor', 'admin']:
        fields.append("status = ?")
        params.append(data['status'])
    
    if 'notes' in data:
        fields.append("notes = ?")
        params.append(sanitize_input(data['notes']))
    
    # Patient bekor qilishi mumkin
    if user_type == 'patient' and data.get('status') == 'cancelled':
        fields.append("status = ?")
        params.append('cancelled')
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE appointments SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Qabul yangilandi'})


@app.route('/api/appointments/<int:id>', methods=['DELETE'])
@login_required_any
def delete_appointment(id):
    """Qabulni o'chirish."""
    user_type = session.get('user_type')
    user_id = session.get('user_id')
    
    appointment = query_db("SELECT * FROM appointments WHERE id = ?", (id,), one=True)
    if not appointment:
        return jsonify({'success': False, 'message': 'Qabul topilmadi'}), 404
    
    if user_type == 'patient' and appointment['patient_id'] != user_id:
        return jsonify({'success': False, 'message': 'Ruxsat yo\'q'}), 403
    
    if user_type == 'doctor' and appointment['doctor_id'] != user_id:
        return jsonify({'success': False, 'message': 'Ruxsat yo\'q'}), 403
    
    execute_db("DELETE FROM appointments WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Qabul o\'chirildi'})


# =============================================================================
# PRESCRIPTIONS ROUTES
# =============================================================================
@app.route('/api/prescriptions', methods=['POST'])
@login_required_doctor
def create_prescription():
    """Doctor retsept yozadi."""
    data = request.get_json() or {}
    doctor_id = session.get('user_id')
    
    patient_id = data.get('patient_id')
    appointment_id = data.get('appointment_id')
    diagnosis = sanitize_input(data.get('diagnosis'))
    medicines = sanitize_input(data.get('medicines'))
    dosage = sanitize_input(data.get('dosage'))
    instructions = sanitize_input(data.get('instructions'))
    follow_up_date = sanitize_input(data.get('follow_up_date'))
    
    if not patient_id or not diagnosis or not medicines:
        return jsonify({'success': False, 'message': 'Barcha majburiy maydonlarni to\'ldiring'})
    
    prescription_id = execute_db('''
        INSERT INTO prescriptions 
        (patient_id, doctor_id, appointment_id, diagnosis, medicines, dosage, instructions, follow_up_date)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (patient_id, doctor_id, appointment_id, diagnosis, medicines, 
          dosage, instructions, follow_up_date))
    
    # Bemorga bildirishnoma
    execute_db('''
        INSERT INTO notifications (user_id, user_type, title, message)
        VALUES (?, 'patient', 'Yangi retsept', 'Sizga yangi retsept yozildi')
    ''', (patient_id,))
    
    return jsonify({
        'success': True, 
        'message': 'Retsept muvaffaqiyatli yozildi',
        'id': prescription_id
    })


@app.route('/api/prescriptions')
@login_required_any
def get_prescriptions():
    """Retseptlarni olish."""
    user_type = session.get('user_type')
    user_id = session.get('user_id')
    
    if user_type == 'patient':
        rows = query_db('''
            SELECT p.*, d.full_name as doctor_name, d.specialization
            FROM prescriptions p
            JOIN doctors d ON p.doctor_id = d.id
            WHERE p.patient_id = ?
            ORDER BY p.created_at DESC
        ''', (user_id,))
    elif user_type == 'doctor':
        rows = query_db('''
            SELECT p.*, pat.full_name as patient_name
            FROM prescriptions p
            JOIN patients pat ON p.patient_id = pat.id
            WHERE p.doctor_id = ?
            ORDER BY p.created_at DESC
        ''', (user_id,))
    else:
        rows = query_db('''
            SELECT p.*, pat.full_name as patient_name, d.full_name as doctor_name
            FROM prescriptions p
            JOIN patients pat ON p.patient_id = pat.id
            JOIN doctors d ON p.doctor_id = d.id
            ORDER BY p.created_at DESC
        ''')
    
    return jsonify({'success': True, 'prescriptions': [dict(r) for r in rows]})


# =============================================================================
# LABORATORY ROUTES
# =============================================================================
@app.route('/api/laboratory', methods=['POST'])
@login_required_doctor
def create_lab_test():
    """Laboratoriya testi yaratish."""
    data = request.get_json() or {}
    doctor_id = session.get('user_id')
    
    patient_id = data.get('patient_id')
    test_name = sanitize_input(data.get('test_name'))
    test_type = sanitize_input(data.get('test_type'))
    notes = sanitize_input(data.get('notes'))
    
    if not patient_id or not test_name:
        return jsonify({'success': False, 'message': 'Barcha majburiy maydonlarni to\'ldiring'})
    
    lab_id = execute_db('''
        INSERT INTO laboratory (patient_id, doctor_id, test_name, test_type, notes)
        VALUES (?, ?, ?, ?, ?)
    ''', (patient_id, doctor_id, test_name, test_type, notes))
    
    return jsonify({
        'success': True, 
        'message': 'Laboratoriya testi yaratildi',
        'id': lab_id
    })


@app.route('/api/laboratory/<int:id>', methods=['PUT'])
@login_required_doctor
def update_lab_test(id):
    """Laboratoriya testi natijasini yangilash."""
    data = request.get_json() or {}
    doctor_id = session.get('user_id')
    
    test = query_db("SELECT * FROM laboratory WHERE id = ?", (id,), one=True)
    if not test or test['doctor_id'] != doctor_id:
        return jsonify({'success': False, 'message': 'Test topilmadi'}), 404
    
    fields = []
    params = []
    
    for field in ['test_name', 'test_type', 'result', 'status', 'notes']:
        if field in data:
            fields.append(f"{field} = ?")
            params.append(data[field] if field != 'notes' else sanitize_input(data[field]))
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE laboratory SET {', '.join(fields)} WHERE id = ?", params)
    
    # Bemorga bildirishnoma
    if data.get('result'):
        execute_db('''
            INSERT INTO notifications (user_id, user_type, title, message)
            VALUES (?, 'patient', 'Laboratoriya natijasi', 'Sizning tahlil natijangiz tayyor')
        ''', (test['patient_id'],))
    
    return jsonify({'success': True, 'message': 'Test yangilandi'})


@app.route('/api/laboratory')
@login_required_any
def get_lab_tests():
    """Laboratoriya testlarini olish."""
    user_type = session.get('user_type')
    user_id = session.get('user_id')
    
    if user_type == 'patient':
        rows = query_db('''
            SELECT l.*, d.full_name as doctor_name
            FROM laboratory l
            JOIN doctors d ON l.doctor_id = d.id
            WHERE l.patient_id = ?
            ORDER BY l.created_at DESC
        ''', (user_id,))
    elif user_type == 'doctor':
        rows = query_db('''
            SELECT l.*, pat.full_name as patient_name
            FROM laboratory l
            JOIN patients pat ON l.patient_id = pat.id
            WHERE l.doctor_id = ?
            ORDER BY l.created_at DESC
        ''', (user_id,))
    else:
        rows = query_db('''
            SELECT l.*, pat.full_name as patient_name, d.full_name as doctor_name
            FROM laboratory l
            JOIN patients pat ON l.patient_id = pat.id
            JOIN doctors d ON l.doctor_id = d.id
            ORDER BY l.created_at DESC
        ''')
    
    return jsonify({'success': True, 'tests': [dict(r) for r in rows]})


# =============================================================================
# PHARMACY ROUTES
# =============================================================================
@app.route('/api/pharmacy')
def get_pharmacy():
    """Dori-darmonlar ro'yxati."""
    search = request.args.get('search', '')
    
    if search:
        rows = query_db('''
            SELECT * FROM pharmacy 
            WHERE medicine_name LIKE ? OR category LIKE ?
            ORDER BY medicine_name
        ''', (f'%{search}%', f'%{search}%'))
    else:
        rows = query_db("SELECT * FROM pharmacy ORDER BY medicine_name")
    
    return jsonify({'success': True, 'medicines': [dict(r) for r in rows]})


@app.route('/api/admin/pharmacy', methods=['POST'])
@login_required_admin
def create_medicine():
    """Yangi dori qo'shish."""
    data = request.get_json() or {}
    
    medicine_name = sanitize_input(data.get('medicine_name'))
    category = sanitize_input(data.get('category'))
    manufacturer = sanitize_input(data.get('manufacturer'))
    price = data.get('price', 0)
    stock = data.get('stock', 0)
    description = sanitize_input(data.get('description'))
    expiry_date = sanitize_input(data.get('expiry_date'))
    
    if not medicine_name:
        return jsonify({'success': False, 'message': 'Dori nomi majburiy'})
    
    med_id = execute_db('''
        INSERT INTO pharmacy 
        (medicine_name, category, manufacturer, price, stock, description, expiry_date)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (medicine_name, category, manufacturer, price, stock, description, expiry_date))
    
    return jsonify({'success': True, 'message': 'Dori qo\'shildi', 'id': med_id})


@app.route('/api/admin/pharmacy/<int:id>', methods=['PUT'])
@login_required_admin
def update_medicine(id):
    """Dorini yangilash."""
    data = request.get_json() or {}
    
    fields = []
    params = []
    
    for field in ['medicine_name', 'category', 'manufacturer', 'price', 
                  'stock', 'description', 'expiry_date']:
        if field in data:
            fields.append(f"{field} = ?")
            value = data[field]
            if field in ['medicine_name', 'category', 'manufacturer', 'description', 'expiry_date']:
                value = sanitize_input(value)
            params.append(value)
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE pharmacy SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Dori yangilandi'})


@app.route('/api/admin/pharmacy/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_medicine(id):
    """Dorini o'chirish."""
    execute_db("DELETE FROM pharmacy WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Dori o\'chirildi'})


# =============================================================================
# BLOG ROUTES
# =============================================================================
@app.route('/api/blog')
def get_blog_posts():
    """Blog postlarini olish."""
    search = request.args.get('search', '')
    category = request.args.get('category', '')
    
    query = "SELECT * FROM blog WHERE published = 1"
    params = []
    
    if search:
        query += " AND (title LIKE ? OR content LIKE ?)"
        params.extend([f'%{search}%', f'%{search}%'])
    
    if category:
        query += " AND category = ?"
        params.append(category)
    
    query += " ORDER BY created_at DESC"
    
    rows = query_db(query, params)
    return jsonify({'success': True, 'posts': [dict(r) for r in rows]})


@app.route('/api/blog/<int:id>')
def get_blog_post(id):
    """Bitta blog postini olish."""
    post = query_db("SELECT * FROM blog WHERE id = ?", (id,), one=True)
    if not post:
        return jsonify({'success': False, 'message': 'Post topilmadi'}), 404
    
    # Ko'rishlar sonini oshirish
    execute_db("UPDATE blog SET views = views + 1 WHERE id = ?", (id,))
    
    return jsonify({'success': True, 'post': dict(post)})


@app.route('/api/admin/blog', methods=['POST'])
@login_required_admin
def create_blog_post():
    """Yangi blog posti yaratish."""
    data = request.get_json() or {}
    
    title = sanitize_input(data.get('title'))
    content = sanitize_input(data.get('content'))
    author = sanitize_input(data.get('author', session.get('user_name')))
    category = sanitize_input(data.get('category'))
    
    if not title or not content:
        return jsonify({'success': False, 'message': 'Sarlavha va mazmun majburiy'})
    
    post_id = execute_db('''
        INSERT INTO blog (title, content, author, category) VALUES (?, ?, ?, ?)
    ''', (title, content, author, category))
    
    return jsonify({'success': True, 'message': 'Post yaratildi', 'id': post_id})


@app.route('/api/admin/blog/<int:id>', methods=['PUT'])
@login_required_admin
def update_blog_post(id):
    """Blog postini yangilash."""
    data = request.get_json() or {}
    
    fields = []
    params = []
    
    for field in ['title', 'content', 'author', 'category', 'published']:
        if field in data:
            fields.append(f"{field} = ?")
            value = data[field]
            if field in ['title', 'content', 'author', 'category']:
                value = sanitize_input(value)
            params.append(value)
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE blog SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Post yangilandi'})


@app.route('/api/admin/blog/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_blog_post(id):
    """Blog postini o'chirish."""
    execute_db("DELETE FROM blog WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Post o\'chirildi'})


# =============================================================================
# NEWS ROUTES
# =============================================================================
@app.route('/api/news')
def get_news():
    """Yangiliklarni olish."""
    rows = query_db("SELECT * FROM news WHERE published = 1 ORDER BY created_at DESC")
    return jsonify({'success': True, 'news': [dict(r) for r in rows]})


@app.route('/api/admin/news', methods=['POST'])
@login_required_admin
def create_news():
    """Yangi yangilik yaratish."""
    data = request.get_json() or {}
    
    title = sanitize_input(data.get('title'))
    content = sanitize_input(data.get('content'))
    author = sanitize_input(data.get('author', session.get('user_name')))
    
    if not title or not content:
        return jsonify({'success': False, 'message': 'Sarlavha va mazmun majburiy'})
    
    news_id = execute_db('''
        INSERT INTO news (title, content, author) VALUES (?, ?, ?)
    ''', (title, content, author))
    
    return jsonify({'success': True, 'message': 'Yangilik yaratildi', 'id': news_id})


@app.route('/api/admin/news/<int:id>', methods=['PUT'])
@login_required_admin
def update_news(id):
    """Yangilikni yangilash."""
    data = request.get_json() or {}
    
    fields = []
    params = []
    
    for field in ['title', 'content', 'author', 'published']:
        if field in data:
            fields.append(f"{field} = ?")
            value = data[field]
            if field in ['title', 'content', 'author']:
                value = sanitize_input(value)
            params.append(value)
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE news SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Yangilik yangilandi'})


@app.route('/api/admin/news/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_news(id):
    """Yangilikni o'chirish."""
    execute_db("DELETE FROM news WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Yangilik o\'chirildi'})


# =============================================================================
# GALLERY ROUTES
# =============================================================================
@app.route('/api/gallery')
def get_gallery():
    """Galereyani olish."""
    category = request.args.get('category', '')
    
    if category:
        rows = query_db("SELECT * FROM gallery WHERE category = ? ORDER BY created_at DESC", 
                        (category,))
    else:
        rows = query_db("SELECT * FROM gallery ORDER BY created_at DESC")
    
    return jsonify({'success': True, 'images': [dict(r) for r in rows]})


@app.route('/api/admin/gallery', methods=['POST'])
@login_required_admin
def create_gallery_item():
    """Galereyaga rasm qo'shish."""
    data = request.get_json() or {}
    
    title = sanitize_input(data.get('title'))
    description = sanitize_input(data.get('description'))
    image = sanitize_input(data.get('image'))
    category = sanitize_input(data.get('category'))
    
    if not title or not image:
        return jsonify({'success': False, 'message': 'Sarlavha va rasm majburiy'})
    
    gallery_id = execute_db('''
        INSERT INTO gallery (title, description, image, category) VALUES (?, ?, ?, ?)
    ''', (title, description, image, category))
    
    return jsonify({'success': True, 'message': 'Rasm qo\'shildi', 'id': gallery_id})


@app.route('/api/admin/gallery/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_gallery_item(id):
    """Galereyadan rasmni o'chirish."""
    execute_db("DELETE FROM gallery WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Rasm o\'chirildi'})


# =============================================================================
# SERVICES ROUTES
# =============================================================================
@app.route('/api/services')
def get_services():
    """Xizmatlarni olish."""
    rows = query_db("SELECT * FROM services ORDER BY name")
    return jsonify({'success': True, 'services': [dict(r) for r in rows]})


@app.route('/api/admin/services', methods=['POST'])
@login_required_admin
def create_service():
    """Yangi xizmat yaratish."""
    data = request.get_json() or {}
    
    name = sanitize_input(data.get('name'))
    description = sanitize_input(data.get('description'))
    icon = sanitize_input(data.get('icon', '🏥'))
    price = data.get('price', 0)
    
    if not name:
        return jsonify({'success': False, 'message': 'Xizmat nomi majburiy'})
    
    service_id = execute_db('''
        INSERT INTO services (name, description, icon, price) VALUES (?, ?, ?, ?)
    ''', (name, description, icon, price))
    
    return jsonify({'success': True, 'message': 'Xizmat yaratildi', 'id': service_id})


@app.route('/api/admin/services/<int:id>', methods=['PUT'])
@login_required_admin
def update_service(id):
    """Xizmatni yangilash."""
    data = request.get_json() or {}
    
    fields = []
    params = []
    
    for field in ['name', 'description', 'icon', 'price']:
        if field in data:
            fields.append(f"{field} = ?")
            value = data[field]
            if field in ['name', 'description', 'icon']:
                value = sanitize_input(value)
            params.append(value)
    
    if not fields:
        return jsonify({'success': False, 'message': 'Yangilanishi kerak bo\'lgan maydon yo\'q'})
    
    params.append(id)
    execute_db(f"UPDATE services SET {', '.join(fields)} WHERE id = ?", params)
    
    return jsonify({'success': True, 'message': 'Xizmat yangilandi'})


@app.route('/api/admin/services/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_service(id):
    """Xizmatni o'chirish."""
    execute_db("DELETE FROM services WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Xizmat o\'chirildi'})


# =============================================================================
# TESTIMONIALS ROUTES
# =============================================================================
@app.route('/api/testimonials')
def get_testimonials():
    """Fikrlarni olish."""
    rows = query_db("SELECT * FROM testimonials ORDER BY created_at DESC")
    return jsonify({'success': True, 'testimonials': [dict(r) for r in rows]})


# =============================================================================
# CONTACT & MESSAGES ROUTES
# =============================================================================
@app.route('/api/contact', methods=['POST'])
def submit_contact():
    """Aloqa formasi."""
    data = request.get_json() or {}
    
    name = sanitize_input(data.get('name'))
    email = sanitize_input(data.get('email'))
    phone = sanitize_input(data.get('phone'))
    subject = sanitize_input(data.get('subject'))
    message = sanitize_input(data.get('message'))
    
    if not name or not email or not message:
        return jsonify({'success': False, 'message': 'Ism, email va xabar majburiy'})
    
    if not validate_email(email):
        return jsonify({'success': False, 'message': 'Noto\'g\'ri email'})
    
    msg_id = execute_db('''
        INSERT INTO messages (name, email, phone, subject, message)
        VALUES (?, ?, ?, ?, ?)
    ''', (name, email, phone, subject, message))
    
    return jsonify({'success': True, 'message': 'Xabaringiz yuborildi!', 'id': msg_id})


@app.route('/api/admin/messages')
@login_required_admin
def get_messages():
    """Xabarlarni olish."""
    rows = query_db("SELECT * FROM messages ORDER BY created_at DESC")
    return jsonify({'success': True, 'messages': [dict(r) for r in rows]})


@app.route('/api/admin/messages/<int:id>', methods=['PUT'])
@login_required_admin
def update_message_status(id):
    """Xabar holatini yangilash."""
    data = request.get_json() or {}
    status = sanitize_input(data.get('status', 'read'))
    
    execute_db("UPDATE messages SET status = ? WHERE id = ?", (status, id))
    return jsonify({'success': True, 'message': 'Xabar holati yangilandi'})


@app.route('/api/admin/messages/<int:id>', methods=['DELETE'])
@login_required_admin
def delete_message(id):
    """Xabarni o'chirish."""
    execute_db("DELETE FROM messages WHERE id = ?", (id,))
    return jsonify({'success': True, 'message': 'Xabar o\'chirildi'})


# =============================================================================
# EMERGENCY ROUTES
# =============================================================================
@app.route('/api/emergency', methods=['POST'])
def submit_emergency():
    """Favqulodda holat so'rovi."""
    data = request.get_json() or {}
    
    patient_name = sanitize_input(data.get('patient_name'))
    phone = sanitize_input(data.get('phone'))
    location = sanitize_input(data.get('location'))
    condition = sanitize_input(data.get('condition'))
    
    if not patient_name or not phone:
        return jsonify({'success': False, 'message': 'Ism va telefon majburiy'})
    
    emergency_id = execute_db('''
        INSERT INTO emergency_requests (patient_name, phone, location, condition)
        VALUES (?, ?, ?, ?)
    ''', (patient_name, phone, location, condition))
    
    return jsonify({
        'success': True, 
        'message': 'Favqulodda so\'rov qabul qilindi. Tez yordam chiqdi!',
        'id': emergency_id
    })


@app.route('/api/admin/emergency')
@login_required_admin
def get_emergency_requests():
    """Favqulodda so'rovlarni olish."""
    rows = query_db("SELECT * FROM emergency_requests ORDER BY created_at DESC")
    return jsonify({'success': True, 'requests': [dict(r) for r in rows]})


@app.route('/api/admin/emergency/<int:id>', methods=['PUT'])
@login_required_admin
def update_emergency_status(id):
    """Favqulodda so'rov holatini yangilash."""
    data = request.get_json() or {}
    status = sanitize_input(data.get('status', 'in_progress'))
    
    execute_db("UPDATE emergency_requests SET status = ? WHERE id = ?", (status, id))
    return jsonify({'success': True, 'message': 'Holat yangilandi'})


# =============================================================================
# NOTIFICATIONS ROUTES
# =============================================================================
@app.route('/api/notifications')
@login_required_any
def get_notifications():
    """Foydalanuvchi bildirishnomalarini olish."""
    user_id = session.get('user_id')
    user_type = session.get('user_type')
    
    rows = query_db('''
        SELECT * FROM notifications 
        WHERE user_id = ? AND user_type = ?
        ORDER BY created_at DESC
        LIMIT 50
    ''', (user_id, user_type))
    
    return jsonify({'success': True, 'notifications': [dict(r) for r in rows]})


@app.route('/api/notifications/<int:id>/read', methods=['PUT'])
@login_required_any
def mark_notification_read(id):
    """Bildirishnomani o'qilgan deb belgilash."""
    user_id = session.get('user_id')
    user_type = session.get('user_type')
    
    execute_db('''
        UPDATE notifications SET is_read = 1 
        WHERE id = ? AND user_id = ? AND user_type = ?
    ''', (id, user_id, user_type))
    
    return jsonify({'success': True, 'message': 'O\'qilgan deb belgilandi'})


@app.route('/api/notifications/read-all', methods=['PUT'])
@login_required_any
def mark_all_notifications_read():
    """Barcha bildirishnomalarni o'qilgan deb belgilash."""
    user_id = session.get('user_id')
    user_type = session.get('user_type')
    
    execute_db('''
        UPDATE notifications SET is_read = 1 
        WHERE user_id = ? AND user_type = ? AND is_read = 0
    ''', (user_id, user_type))
    
    return jsonify({'success': True, 'message': 'Barchasi o\'qilgan'})


# =============================================================================
# ADMIN DASHBOARD STATISTICS
# =============================================================================
@app.route('/api/admin/statistics')
@login_required_admin
def get_admin_statistics():
    """Admin dashboard statistikasi."""
    stats = {
        'total_doctors': query_db("SELECT COUNT(*) as c FROM doctors", one=True)['c'],
        'total_patients': query_db("SELECT COUNT(*) as c FROM patients", one=True)['c'],
        'total_appointments': query_db("SELECT COUNT(*) as c FROM appointments", one=True)['c'],
        'pending_appointments': query_db(
            "SELECT COUNT(*) as c FROM appointments WHERE status = 'pending'", one=True)['c'],
        'today_appointments': query_db('''
            SELECT COUNT(*) as c FROM appointments 
            WHERE appointment_date = date('now')
        ''', one=True)['c'],
        'total_departments': query_db("SELECT COUNT(*) as c FROM departments", one=True)['c'],
        'total_prescriptions': query_db("SELECT COUNT(*) as c FROM prescriptions", one=True)['c'],
        'total_lab_tests': query_db("SELECT COUNT(*) as c FROM laboratory", one=True)['c'],
        'total_medicines': query_db("SELECT COUNT(*) as c FROM pharmacy", one=True)['c'],
        'total_blog_posts': query_db("SELECT COUNT(*) as c FROM blog", one=True)['c'],
        'total_messages': query_db("SELECT COUNT(*) as c FROM messages", one=True)['c'],
        'new_messages': query_db(
            "SELECT COUNT(*) as c FROM messages WHERE status = 'new'", one=True)['c'],
        'emergency_requests': query_db("SELECT COUNT(*) as c FROM emergency_requests", one=True)['c'],
        'pending_emergency': query_db(
            "SELECT COUNT(*) as c FROM emergency_requests WHERE status = 'pending'", one=True)['c'],
    }
    
    # Oxirgi 7 kunlik qabullar
    weekly = query_db('''
        SELECT appointment_date, COUNT(*) as count
        FROM appointments
        WHERE appointment_date >= date('now', '-7 days')
        GROUP BY appointment_date
        ORDER BY appointment_date
    ''')
    stats['weekly_appointments'] = [dict(r) for r in weekly]
    
    # Bo'limlar bo'yicha shifokorlar
    dept_stats = query_db('''
        SELECT d.name, COUNT(doc.id) as doctor_count
        FROM departments d
        LEFT JOIN doctors doc ON doc.department_id = d.id
        GROUP BY d.id
        ORDER BY doctor_count DESC
    ''')
    stats['department_stats'] = [dict(r) for r in dept_stats]
    
    return jsonify({'success': True, 'statistics': stats})


# =============================================================================
# DOCTOR DASHBOARD
# =============================================================================
@app.route('/api/doctor/dashboard')
@login_required_doctor
def get_doctor_dashboard():
    """Doctor dashboard ma'lumotlari."""
    doctor_id = session.get('user_id')
    
    stats = {
        'today_appointments': query_db('''
            SELECT COUNT(*) as c FROM appointments 
            WHERE doctor_id = ? AND appointment_date = date('now')
        ''', (doctor_id,), one=True)['c'],
        'pending_appointments': query_db('''
            SELECT COUNT(*) as c FROM appointments 
            WHERE doctor_id = ? AND status = 'pending'
        ''', (doctor_id,), one=True)['c'],
        'total_patients': query_db('''
            SELECT COUNT(DISTINCT patient_id) as c FROM appointments 
            WHERE doctor_id = ?
        ''', (doctor_id,), one=True)['c'],
        'total_prescriptions': query_db('''
            SELECT COUNT(*) as c FROM prescriptions WHERE doctor_id = ?
        ''', (doctor_id,), one=True)['c'],
    }
    
    # Bugungi bemorlar
    today_patients = query_db('''
        SELECT a.*, p.full_name as patient_name, p.phone, p.age, p.gender
        FROM appointments a
        JOIN patients p ON a.patient_id = p.id
        WHERE a.doctor_id = ? AND a.appointment_date = date('now')
        ORDER BY a.appointment_time
    ''', (doctor_id,))
    stats['today_patients'] = [dict(r) for r in today_patients]
    
    # Kelgusi qabullar
    upcoming = query_db('''
        SELECT a.*, p.full_name as patient_name, p.phone
        FROM appointments a
        JOIN patients p ON a.patient_id = p.id
        WHERE a.doctor_id = ? AND a.appointment_date >= date('now') AND a.status = 'pending'
        ORDER BY a.appointment_date, a.appointment_time
        LIMIT 10
    ''', (doctor_id,))
    stats['upcoming_appointments'] = [dict(r) for r in upcoming]
    
    return jsonify({'success': True, 'dashboard': stats})


# =============================================================================
# PATIENT DASHBOARD
# =============================================================================
@app.route('/api/patient/dashboard')
@login_required_patient
def get_patient_dashboard():
    """Patient dashboard ma'lumotlari."""
    patient_id = session.get('user_id')
    
    stats = {
        'total_appointments': query_db('''
            SELECT COUNT(*) as c FROM appointments WHERE patient_id = ?
        ''', (patient_id,), one=True)['c'],
        'pending_appointments': query_db('''
            SELECT COUNT(*) as c FROM appointments 
            WHERE patient_id = ? AND status = 'pending'
        ''', (patient_id,), one=True)['c'],
        'completed_appointments': query_db('''
            SELECT COUNT(*) as c FROM appointments 
            WHERE patient_id = ? AND status = 'completed'
        ''', (patient_id,), one=True)['c'],
        'total_prescriptions': query_db('''
            SELECT COUNT(*) as c FROM prescriptions WHERE patient_id = ?
        ''', (patient_id,), one=True)['c'],
        'pending_lab_tests': query_db('''
            SELECT COUNT(*) as c FROM laboratory 
            WHERE patient_id = ? AND status = 'pending'
        ''', (patient_id,), one=True)['c'],
    }
    
    # Kelgusi qabullar
    upcoming = query_db('''
        SELECT a.*, d.full_name as doctor_name, d.specialization,
               dep.name as department_name
        FROM appointments a
        JOIN doctors d ON a.doctor_id = d.id
        LEFT JOIN departments dep ON d.department_id = dep.id
        WHERE a.patient_id = ? AND a.appointment_date >= date('now') AND a.status != 'cancelled'
        ORDER BY a.appointment_date, a.appointment_time
        LIMIT 5
    ''', (patient_id,))
    stats['upcoming_appointments'] = [dict(r) for r in upcoming]
    
    # Oxirgi retseptlar
    recent_prescriptions = query_db('''
        SELECT p.*, d.full_name as doctor_name
        FROM prescriptions p
        JOIN doctors d ON p.doctor_id = d.id
        WHERE p.patient_id = ?
        ORDER BY p.created_at DESC
        LIMIT 5
    ''', (patient_id,))
    stats['recent_prescriptions'] = [dict(r) for r in recent_prescriptions]
    
    return jsonify({'success': True, 'dashboard': stats})


# =============================================================================
# ADMIN SETTINGS
# =============================================================================
@app.route('/api/admin/settings', methods=['PUT'])
@login_required_admin
def update_settings():
    """Sozlamalarni yangilash."""
    data = request.get_json() or {}
    
    for key, value in data.items():
        execute_db('''
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
        ''', (key, sanitize_input(value)))
    
    return jsonify({'success': True, 'message': 'Sozlamalar yangilandi'})


# =============================================================================
# ADMIN USERS MANAGEMENT
# =============================================================================
@app.route('/api/admin/users')
@login_required_admin
def get_all_users():
    """Barcha foydalanuvchilar ro'yxati."""
    admins = query_db("SELECT id, full_name, email, phone, 'admin' as type FROM admins")
    doctors = query_db("SELECT id, full_name, email, phone, 'doctor' as type FROM doctors")
    patients = query_db("SELECT id, full_name, email, phone, 'patient' as type FROM patients")
    
    all_users = [dict(r) for r in admins] + [dict(r) for r in doctors] + [dict(r) for r in patients]
    
    return jsonify({'success': True, 'users': all_users})


# =============================================================================
# ERROR HANDLERS
# =============================================================================
@app.errorhandler(404)
def not_found(e):
    return jsonify({'success': False, 'message': 'Sahifa topilmadi'}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({'success': False, 'message': 'Server xatosi'}), 500


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({'success': False, 'message': 'Usul ruxsat etilmagan'}), 405


# =============================================================================
# STARTUP
# =============================================================================
with app.app_context():
    init_database()


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================
if __name__ == '__main__':
    print("=" * 70)
    print("🏥 HOSPITAL MANAGEMENT SYSTEM ishga tushdi!")
    print("=" * 70)
    print(f"🌐 URL: http://localhost:5000")
    print(f"📧 Admin Email: admin@hospital.com")
    print(f"🔑 Admin Password: Admin@123")
    print("=" * 70)
    app.run(host='0.0.0.0', port=5000, debug=True)