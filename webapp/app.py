import os
import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, redirect, url_for, flash
from system_services import encrypt_and_store_file,recover_file_from_storage
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    login_required,
    logout_user,
    current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import time
from functools import wraps

# 用来存每种操作的耗时

from flask import send_file
import io
from datetime import datetime
app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///app.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.init_app(app)

UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
plt.rcParams["font.sans-serif"] = ["SimHei"]
plt.rcParams["axes.unicode_minus"] = False

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)
class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    filesize = db.Column(db.Integer, nullable=False, default=0)
    object_id = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(50), nullable=False, default="uploaded")
    gathered_tag = db.Column(db.String(255), nullable=True)
    remainder_tag = db.Column(db.String(255), nullable=True)
    dedup_status = db.Column(db.String(50), nullable=False, default="new")
    ref_file_id = db.Column(db.Integer, nullable=True)

class OperationLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    action = db.Column(db.String(100), nullable=False)
    detail = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
class UserSetting(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        unique=True,
        nullable=False
    )

    show_object_id = db.Column(db.Boolean, default=False)
    show_dedup_source = db.Column(db.Boolean, default=True)
    show_saved_space = db.Column(db.Boolean, default=True)

    enable_upload_log = db.Column(db.Boolean, default=True)
    enable_dedup_log = db.Column(db.Boolean, default=True)

class PerformanceRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    operation = db.Column(db.String(100), nullable=False)
    elapsed_ms = db.Column(db.Float, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

def measure_perf(operation_name: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            t0 = time.perf_counter()

            response = fn(*args, **kwargs)

            t1 = time.perf_counter()
            elapsed_ms = (t1 - t0) * 1000

            try:
                record = PerformanceRecord(
                    operation=operation_name,
                    elapsed_ms=elapsed_ms
                )
                db.session.add(record)
                db.session.commit()
            except Exception:
                db.session.rollback()

            return response
        return wrapper
    return decorator
def record_perf(operation_name: str, elapsed_ms: float) -> None:
    """手动记录某一类业务操作耗时，适合在路由内部区分新上传/重复上传。"""
    try:
        record = PerformanceRecord(
            operation=operation_name,
            elapsed_ms=elapsed_ms
        )
        db.session.add(record)
        db.session.commit()
    except Exception:
        db.session.rollback()
def add_log(user_id: int, action: str, detail: str) -> None:
    log = OperationLog(
        user_id=user_id,
        action=action,
        detail=detail
    )
    db.session.add(log)



def get_user_setting(user_id: int) -> UserSetting:
    setting = UserSetting.query.filter_by(user_id=user_id).first()

    if setting is None:
        setting = UserSetting(
            user_id=user_id,
            show_object_id=False,
            show_dedup_source=True,
            show_saved_space=True,
            enable_upload_log=True,
            enable_dedup_log=True,
        )
        db.session.add(setting)
        db.session.commit()

    return setting
@login_manager.user_loader
def load_user(user_id: str):
    return User.query.get(int(user_id))


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        confirm = request.form.get("confirm", "").strip()

        if not username or not password:
            flash("用户名和密码不能为空。")
            return redirect(url_for("register"))

        if password != confirm:
            flash("两次输入的密码不一致。")
            return redirect(url_for("register"))

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash("该用户名已存在，请换一个。")
            return redirect(url_for("register"))

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        flash("注册成功，请登录。")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        user = User.query.filter_by(username=username).first()
        if user is None or not user.check_password(password):
            flash("用户名或密码错误。")
            return redirect(url_for("login"))

        login_user(user)
        flash("登录成功。")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


# @app.route("/dashboard")
# @login_required
# def dashboard():
#     files=File.query.filter_by(owner_id=current_user.id).all()
#     return render_template("dashboard.html", username=current_user.username,files=files)

# def dashboard():
#     files = File.query.filter_by(owner_id=current_user.id).all()
#
#     total_files = len(files)
#     duplicate_files = sum(1 for f in files if f.dedup_status == "duplicate")
#     unique_objects = len(set(f.object_id for f in files if f.object_id))
#     saved_space = sum(f.filesize for f in files if f.dedup_status == "duplicate")
#
#     return render_template(
#         "dashboard.html",
#         username=current_user.username,
#         files=files,
#         total_files=total_files,
#         duplicate_files=duplicate_files,
#         unique_objects=unique_objects,
#         saved_space=saved_space,
#     )
@app.route("/dashboard")
@login_required
@measure_perf("dashboard_load")
def dashboard():
    files = File.query.filter_by(owner_id=current_user.id).all()

    total_files = len(files)
    duplicate_files = sum(1 for f in files if f.dedup_status == "duplicate")
    unique_objects = len(set(f.object_id for f in files if f.object_id))
    saved_space = sum(f.filesize for f in files if f.dedup_status == "duplicate")

    setting = get_user_setting(current_user.id)

    return render_template(
        "dashboard.html",
        username=current_user.username,
        files=files,
        total_files=total_files,
        duplicate_files=duplicate_files,
        unique_objects=unique_objects,
        saved_space=saved_space,
        setting=setting,
    )
@app.route("/settings", methods=["GET", "POST"])
@login_required
@measure_perf("settings")
def settings():
    setting = get_user_setting(current_user.id)

    if request.method == "POST":
        setting.show_object_id = request.form.get("show_object_id") == "on"
        setting.show_dedup_source = request.form.get("show_dedup_source") == "on"
        setting.show_saved_space = request.form.get("show_saved_space") == "on"
        setting.enable_upload_log = request.form.get("enable_upload_log") == "on"
        setting.enable_dedup_log = request.form.get("enable_dedup_log") == "on"
        db.session.commit()
        add_log(
            current_user.id,
            "系统设置",
            "用户更新了系统个性化设置"
        )
        db.session.commit()

        flash("系统设置已保存。")
        return redirect(url_for("settings"))

    return render_template("settings.html", setting=setting)
@app.route("/logs")
@login_required
@measure_perf("log_query")
def logs():
    logs = OperationLog.query.filter_by(
        user_id=current_user.id
    ).order_by(OperationLog.created_at.desc()).all()

    return render_template("logs.html", logs=logs)
@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("你已退出登录。")
    return redirect(url_for("index"))

@app.route("/upload", methods=["POST"])
@login_required


# def upload():
#     file = request.files.get("file")
#
#     if file is None or file.filename == "":
#         flash("请选择文件")
#         return redirect(url_for("dashboard"))
#
#     filepath = os.path.join(UPLOAD_FOLDER, file.filename)
#     file.save(filepath)
#
#     with open(filepath, "rb") as f:
#         data = f.read()
#
#     try:
#         result = encrypt_and_store_file(data)
#
#         new_file = File(
#             filename=file.filename,
#             owner_id=current_user.id,
#             filesize=result["filesize"],
#             object_id=result["object_id"],
#             status=result["status"],
#         )
#         db.session.add(new_file)
#         db.session.commit()
#
#         flash("文件上传并加密存储成功")
#     except Exception as e:
#         flash(f"文件上传失败：{e}")
#
#     return redirect(url_for("dashboard"))

def upload():
    file = request.files.get("file")

    if file is None or file.filename == "":
        flash("请选择文件")
        return redirect(url_for("dashboard"))
    t_upload_start = time.perf_counter()

    safe_name = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, safe_name)
    file.save(filepath)

    with open(filepath, "rb") as f:
        data = f.read()

    try:
        t_dedup_start = time.perf_counter()
        result = encrypt_and_store_file(data)
        setting = get_user_setting(current_user.id)
        gathered_tag = result["gathered_tag"]
        remainder_tag = result["remainder_tag"]


        duplicate_file = File.query.filter_by(
            gathered_tag=gathered_tag,
            remainder_tag=remainder_tag
        ).first()

        elapsed_dedup_ms = (time.perf_counter() - t_dedup_start) * 1000
        if duplicate_file:

            record_perf("dedup_hit", elapsed_dedup_ms)
            new_file = File(
                filename=safe_name,
                owner_id=current_user.id,
                filesize=result["filesize"],
                object_id=duplicate_file.object_id,
                status="deduplicated",
                gathered_tag=gathered_tag,
                remainder_tag=remainder_tag,
                dedup_status="duplicate",
                ref_file_id=duplicate_file.id,
            )
            if setting.enable_dedup_log:
                add_log(
                    current_user.id,
                    "去重命中",
                    f"文件 {safe_name} 被判定为重复文件，复用对象 {duplicate_file.object_id}"
                )
            flash("检测到重复文件：系统复用已有云端密文对象，未重复存储。")

        else:
            operation_type = "upload_new"

            new_file = File(
                filename=safe_name,
                owner_id=current_user.id,
                filesize=result["filesize"],
                object_id=result["object_id"],
                status=result["status"],
                gathered_tag=gathered_tag,
                remainder_tag=remainder_tag,
                dedup_status="new",
                ref_file_id=None,
            )
            if setting.enable_upload_log:
                add_log(
                    current_user.id,
                    "文件上传",
                    f"文件 {safe_name} 加密存储成功，对象ID：{result['object_id']}"
                )
                elapsed_ms = (time.perf_counter() - t_upload_start) * 1000
                record_perf(operation_type, elapsed_ms)
            flash("文件上传并加密存储成功：未发现重复文件。")

        db.session.add(new_file)
        db.session.commit()

    except Exception as e:
        db.session.rollback()
        elapsed_ms = (time.perf_counter() - t_upload_start) * 1000
        record_perf("upload_failed", elapsed_ms)
        flash(f"文件上传失败：{e}")

    return redirect(url_for("dashboard"))

@app.route("/download/<int:file_id>")
@login_required
@measure_perf("download")
def download(file_id):
    f = File.query.get_or_404(file_id)

    if f.owner_id != current_user.id:
        flash("你没有权限下载这个文件")
        return redirect(url_for("dashboard"))

    try:
        recovered_data = recover_file_from_storage(f.object_id)
        add_log(
            current_user.id,
            "文件下载",
            f"用户下载文件 {f.filename}"
        )
        db.session.commit()
        return send_file(
            io.BytesIO(recovered_data),
            as_attachment=True,
            download_name=f.filename
        )
    except Exception as e:
        flash(f"下载失败：{e}")
        return redirect(url_for("dashboard"))
@app.route("/delete/<int:file_id>", methods=["POST"])
@login_required
@measure_perf("delete_file")
def delete_file(file_id):
    f = File.query.get_or_404(file_id)

    if f.owner_id != current_user.id:
        flash("你没有权限删除这个文件")
        return redirect(url_for("dashboard"))

    filename = f.filename

    db.session.delete(f)

    add_log(
        current_user.id,
        "文件删除",
        f"用户删除文件记录 {filename}"
    )

    db.session.commit()

    flash("文件记录已删除。")
    return redirect(url_for("dashboard"))
@app.route("/perf")
@login_required
def perf():
    records = PerformanceRecord.query.all()

    stats = {}

    for r in records:
        stats.setdefault(r.operation, []).append(r.elapsed_ms)

    result = {}

    for operation, values in stats.items():
        result[operation] = {
            "count": len(values),
            "avg_ms": round(sum(values) / len(values), 3),
            "min_ms": round(min(values), 3),
            "max_ms": round(max(values), 3),
        }

    return result
def _get_average_times(operation_names):
    """按指定顺序返回各操作的平均耗时，只统计已有数据。"""
    averages = []
    labels = []

    label_map = {
        "dashboard_load": "仪表盘加载",
        "settings": "系统设置",
        "log_query": "日志查询",
        "upload_new": "新文件上传",
        "dedup_hit": "重复文件命中",
        "download": "文件下载",
        "delete_file": "文件删除",
    }

    for operation in operation_names:
        values = [
            r.elapsed_ms
            for r in PerformanceRecord.query.filter_by(operation=operation).all()
        ]

        if values:
            labels.append(label_map.get(operation, operation))
            averages.append(sum(values) / len(values))

    return labels, averages
def _save_bar_chart(labels, values, title, filename):
    if not labels:
        return None

    os.makedirs(app.static_folder, exist_ok=True)

    plt.figure(figsize=(8, 5))
    plt.bar(labels, values)
    plt.xlabel("操作类型")
    plt.ylabel("平均后端处理耗时（ms）")
    plt.title(title)
    plt.xticks(rotation=20)
    plt.tight_layout()

    chart_path = os.path.join(app.static_folder, filename)
    plt.savefig(chart_path, dpi=300)
    plt.close()

    return chart_path
#
@app.route("/perf_chart")
@login_required
def perf_chart():
    """兼容旧入口：默认跳转到文件业务类性能图。"""
    return redirect(url_for("perf_chart_file"))
@app.route("/perf_chart/interaction")
@login_required
def perf_chart_interaction():
    """交互类操作：页面加载、设置、日志查询。"""
    labels, values = _get_average_times([
        "dashboard_load",
        "settings",
        "log_query",
    ])

    chart_path = _save_bar_chart(
        labels,
        values,
        "Interactive Operation Processing Time",
        "perf_interaction_chart.png"
    )

    if chart_path is None:
        flash("暂无交互类性能统计数据。")
        return redirect(url_for("dashboard"))

    return send_file(chart_path, mimetype="image/png")
@app.route("/perf_chart/file")
@login_required
def perf_chart_file():
    """文件业务类操作：新上传、重复上传、下载、删除。"""
    labels, values = _get_average_times([
        "upload_new",
        "dedup_hit",
        "download",
        "delete_file",
    ])

    chart_path = _save_bar_chart(
        labels,
        values,
        "File Operation Processing Time",
        "perf_file_chart.png"
    )

    if chart_path is None:
        flash("暂无文件业务类性能统计数据。")
        return redirect(url_for("dashboard"))

    return send_file(chart_path, mimetype="image/png")
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)