import asyncio
import os
import time
from dotenv import load_dotenv
from flask import (
    Flask, render_template, redirect, url_for, request, flash, abort
)
from flask_bootstrap import Bootstrap5
from flask_login import (
    UserMixin, LoginManager, login_user, logout_user,
    current_user, login_required,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import Integer, String, Float, ForeignKey, DateTime, Boolean
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from werkzeug.security import generate_password_hash, check_password_hash
from wtforms import StringField, SubmitField, PasswordField
from wtforms.validators import DataRequired, Email, Length
from safepay_python.safepay import Safepay
from datetime import datetime

load_dotenv()

app = Flask(__name__)

# -------------------------------- CONFIG --------------------------------
def get_db_uri() -> str:
    url = make_url(os.environ["DATABASE_URL"])
    url = url.set(drivername="postgresql+pg8000", query={})
    return url.render_as_string(hide_password=False)


app.config["SECRET_KEY"] = os.getenv("CSRF")
app.config["WTF_CSRF_TIME_LIMIT"] = None
app.config["SQLALCHEMY_DATABASE_URI"] = get_db_uri()
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "connect_args": {"ssl_context": True, "timeout": 30},
    "pool_size": 3,
    "max_overflow": 2,
    "pool_pre_ping": True,
    "pool_recycle": 300,
}

csrf = CSRFProtect(app)
Bootstrap5(app)

# -------------------------------- PAYMENT GATEWAY --------------------------------
safepay = Safepay({
    "environment": "sandbox",                       # switch to "production" at launch
    "apiKey": os.getenv("API_KEY"),
    "v1Secret": os.getenv("SECRET_API_KEY"),
    "webhookSecret": os.getenv("WEBHOOK_SECRET"),
})

# Safepay PKR is in paisa. Store prices as Rupees in DB, convert only at the gateway.
PKR_TO_PAISA = 100


def to_gateway_amount(rupees: float) -> int:
    return int(round(rupees * PKR_TO_PAISA))


# -------------------------------- FORMS --------------------------------
class RegisterForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired()])
    email = StringField("Email", validators=[DataRequired(), Email()])
    password = PasswordField("Password", validators=[DataRequired(), Length(8)])
    submit = SubmitField("Sign Me Up!")


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Login!")


# -------------------------------- DATABASE -----------------------------
class Base(DeclarativeBase):
    pass


db = SQLAlchemy(model_class=Base)
db.init_app(app)


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(250), nullable=False)
    email: Mapped[str] = mapped_column(String(250), unique=True, nullable=False)
    password: Mapped[str] = mapped_column(String(250), nullable=False)


class Product(db.Model):
    __tablename__ = "products"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(50), nullable=False)
    img_url: Mapped[str] = mapped_column(String(500), nullable=False)
    price: Mapped[float] = mapped_column(Float, nullable=False)


class Cart(db.Model):
    __tablename__ = "cart_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(250), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id"), nullable=False)
    product: Mapped["Product"] = relationship("Product")


class Order(db.Model):
    """One row per checkout attempt. Source of truth for 'did the user pay?'."""
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)

    # Items snapshot: JSON string of [{name, price, qty}] so cart changes later
    # don't mutate what the order says.
    items_json: Mapped[str] = mapped_column(String(4000), nullable=False)

    amount_rupees: Mapped[float] = mapped_column(Float, nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, default="PKR")

    # Safepay identifiers
    tracker_token: Mapped[str] = mapped_column(String(200), nullable=True)
    order_ref: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)

    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    # pending | paid | failed | cancelled

    paid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    paid_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)


with app.app_context():
    db.create_all()

# -------------------------------- LOGIN MANAGER --------------------------------
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# -------------------------------- HELPERS --------------------------------
def get_cart_items():
    return db.session.execute(
        db.select(Cart).where(Cart.user_id == current_user.id)
    ).scalars().all()


def serialize_items(items):
    import json
    return json.dumps([
        {"name": i.name, "price": i.product.price, "product_id": i.product_id}
        for i in items
    ])


# -------------------------------- ROUTES --------------------------------
@app.route("/")
def home():
    return render_template("index.html", user=current_user)


@app.route("/signup", methods=["POST", "GET"])
def signup():
    reg_form = RegisterForm()
    if reg_form.validate_on_submit():
        email = reg_form.email.data.strip().lower()
        user = db.session.execute(db.select(User).where(User.email == email)).scalar()
        if user:
            flash("User already present. Try logging in.")
            return redirect(url_for("login"))
        hashed_password = generate_password_hash(
            reg_form.password.data, method="pbkdf2:sha256", salt_length=8
        )
        new_user = User(name=reg_form.name.data, email=email, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        login_user(new_user)
        return redirect(url_for("home"))
    return render_template("signup.html", user=current_user, form=reg_form)


@app.route("/login", methods=["POST", "GET"])
def login():
    login_form = LoginForm()
    if login_form.validate_on_submit():
        email = login_form.email.data.strip().lower()
        user = db.session.execute(db.select(User).where(User.email == email)).scalar()
        if not user:
            flash("Not found. Sign up instead.")
            return redirect(url_for("signup"))
        if not check_password_hash(user.password, login_form.password.data):
            flash("Incorrect password.")
        else:
            login_user(user)
            return redirect(url_for("home"))
    return render_template("login.html", user=current_user, form=login_form)


@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("home"))


@app.route("/search")
def search():
    searched_item = request.args.get("search", "").strip()
    products_list = db.session.execute(
        db.select(Product).where(Product.title.ilike(f"%{searched_item}%"))
    ).scalars().all()
    return render_template(
        "product.html", user=current_user,
        product_name=searched_item, items=products_list,
    )


@app.route("/cart/add/<int:item_id>", methods=["POST"])
@login_required
def add_to_cart(item_id):
    product = db.get_or_404(Product, item_id)
    db.session.add(Cart(name=product.title, user_id=current_user.id, product_id=product.id))
    db.session.commit()
    flash(f"{product.title} added to cart ✓")
    return redirect(request.referrer or url_for("search"))


@app.route("/buy/<int:item_id>", methods=["POST"])
@login_required
def buy(item_id):
    # TODO: add item, skip cart, go straight to /checkout
    return redirect(request.referrer or url_for("search"))


@app.route("/checkout")
@login_required
def checkout():
    items = get_cart_items()
    total = sum(item.product.price for item in items)
    return render_template(
        "checkout.html", items=items, total=total, user=current_user
    )


# ---------------------------------- PAYMENT ROUTES --------------------------------------
@app.route("/pay", methods=["POST"])
@login_required
def pay():
    # WORKAROUND: safepay_python calls asyncio.get_event_loop() internally,
    # but Flask runs this route in a worker thread which has no event loop
    # on Python 3.12+. Create/set one for this thread before touching the SDK.
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    items = get_cart_items()
    if not items:
        flash("Your cart is empty.")
        return redirect(url_for("checkout"))

    total_rupees = sum(item.product.price for item in items)
    order_ref = f"ORDER-{current_user.id}-{int(time.time())}"

    order = Order(
        user_id=current_user.id,
        items_json=serialize_items(items),
        amount_rupees=total_rupees,
        order_ref=order_ref,
    )
    db.session.add(order)
    db.session.commit()

    # Step 1: tracker token
    try:
        payment_response = safepay.set_payment_details({
            "amount": to_gateway_amount(total_rupees),
            "currency": "PKR",
        })
        token = payment_response["data"]["token"]
    except Exception as exc:
        order.status = "failed"
        db.session.commit()
        app.logger.exception("Safepay set_payment_details failed: %s", exc)
        flash("Could not start payment. Please try again.")
        return redirect(url_for("checkout"))

    order.tracker_token = token
    db.session.commit()

    # Step 2: checkout URL
    base_url = request.host_url.rstrip("/")
    try:
        checkout_url = safepay.get_checkout_url({
            "beacon": token,
            "cancelUrl": f"{base_url}{url_for('payment_cancel', order_ref=order_ref)}",
            "redirectUrl": f"{base_url}{url_for('payment_success', order_ref=order_ref)}",
            "orderId": order_ref,
            "source": "custom",
            "webhooks": True,
        })
    except Exception as exc:
        order.status = "failed"
        db.session.commit()
        app.logger.exception("Safepay get_checkout_url failed: %s", exc)
        flash("Could not start payment. Please try again.")
        return redirect(url_for("checkout"))

    return redirect(checkout_url)


@app.route("/payment/success", methods=["GET", "POST"])
@csrf.exempt
@login_required
def payment_success():
    src = request.values

    request_sig     = src.get("sig") or src.get("signature")
    request_tracker = src.get("tracker") or src.get("beacon") \
                      or src.get("tracker_token")
    order_ref       = src.get("order_id") or src.get("orderId") \
                      or request.args.get("order_ref")

    app.logger.info(
        "payment_success hit: order_ref=%s tracker=%s sig_present=%s form=%s args=%s",
        order_ref, request_tracker, bool(request_sig),
        dict(request.form), dict(request.args),
    )

    # ---- Locate order: order_ref, then tracker, then latest pending for user ----
    order = None
    if order_ref:
        order = db.session.execute(
            db.select(Order).where(
                Order.order_ref == order_ref,
                Order.user_id == current_user.id,
            )
        ).scalar()
    if order is None and request_tracker:
        order = db.session.execute(
            db.select(Order).where(
                Order.tracker_token == request_tracker,
                Order.user_id == current_user.id,
            )
        ).scalar()
    if order is None:
        # Last-ditch: the most recent pending order for this user.
        order = db.session.execute(
            db.select(Order)
            .where(Order.user_id == current_user.id, Order.status == "pending")
            .order_by(Order.created_at.desc())
        ).scalars().first()

    # ---- Try to verify signature ONLY if Safepay actually gave us one ----
    is_valid = False
    if request_sig and request_tracker:
        try:
            is_valid = safepay.is_signature_valid({
                "sig": request_sig,
                "tracker": request_tracker,
            })
        except Exception:
            app.logger.exception("Safepay signature verification raised")
            is_valid = False

    if is_valid and order and not order.paid:
        order.paid = True
        order.status = "paid"
        order.paid_at = datetime.utcnow()
        db.session.execute(db.delete(Cart).where(Cart.user_id == current_user.id))
        db.session.commit()
        flash("Payment received. Thank you for your order!")
        return redirect(url_for("home"))

    # ---- Signature missing or invalid: DON'T accuse the user. ----
    # The webhook is the authoritative source; confirm there.
    if order:
        app.logger.info(
            "payment_success: deferring order_ref=%s to webhook (sig_valid=%s)",
            order.order_ref, is_valid,
        )
    flash("Payment submitted. Your order will be confirmed once Safepay notifies us.")
    return redirect(url_for("home"))

@app.route("/payment/cancel", methods=["GET", "POST"])
@csrf.exempt
@login_required
def payment_cancel():
    order_ref = request.values.get("order_ref") \
                or request.values.get("orderId") \
                or request.values.get("order_id")
    if order_ref:
        order = db.session.execute(
            db.select(Order).where(
                Order.order_ref == order_ref,
                Order.user_id == current_user.id,
            )
        ).scalar()
        if order and order.status == "pending":
            order.status = "cancelled"
            db.session.commit()
    flash("Payment cancelled.")
    return redirect(url_for("checkout"))

import base64
import hmac
import hashlib
from datetime import datetime, timezone

@app.route("/webhook", methods=["POST"])
@csrf.exempt
def webhook():
    # 1. Get raw body and signature headers
    raw_body = request.get_data()  # Must use bytes, cannot parse JSON first
    signature = request.headers.get("X-SFPY-SIGNATURE", "")
    timestamp = request.headers.get("X-SFPY-TIMESTAMP", "")
    event_id = request.headers.get("X-SFPY-EVENT-ID", "")

    # 2. Verify timestamp validity (prevent replay attacks, recommend ±5 minutes)
    try:
        ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        if abs((now - ts).total_seconds()) > 300:
            app.logger.warning("Webhook timestamp too old: %s", timestamp)
            return {"status": "stale timestamp"}, 400
    except (ValueError, TypeError):
        app.logger.warning("Invalid timestamp header: %s", timestamp)
        return {"status": "invalid timestamp"}, 400

    # 3. Signature verification: signed message = timestamp + '.' + raw body
    #    Secret key is Base64 encoded, needs decoding first
    try:
        secret = base64.b64decode(os.environ["WEBHOOK_SECRET"])
        mac = hmac.new(secret, digestmod=hashlib.sha256)
        mac.update(timestamp.encode())
        mac.update(b".")
        mac.update(raw_body)
        expected = "sha256=" + mac.hexdigest()
    except Exception:
        app.logger.exception("Webhook signature computation failed")
        return {"status": "error"}, 400

    if not hmac.compare_digest(expected, signature):
        app.logger.warning(
            "Webhook signature mismatch. expected=%s got=%s",
            expected, signature
        )
        return {"status": "invalid signature"}, 400

    # 4. Signature verified, now parse JSON
    data = request.get_json(silent=True) or {}
    app.logger.info("Safepay webhook verified: %s", data)

    # 5. Extract order reference and status
    #    Safepay webhook payload structure example:
    #    {"notification": {"tracker": "...", "state": "PAID", ...}, ...}
    notification = data.get("notification") or {}
    order_ref = (
        notification.get("order_id")
        or data.get("orderId")
        or data.get("order_id")
        or notification.get("tracker")
        or data.get("tracker")
    )
    status = (
        notification.get("state")
        or data.get("state")
        or data.get("status")
    )

    if not order_ref:
        app.logger.warning("Webhook missing order reference: %s", data)
        return {"status": "no order ref"}, 200

    # 6. Find order: match by order_ref first, fall back to tracker_token
    order = db.session.execute(
        db.select(Order).where(Order.order_ref == order_ref)
    ).scalar()
    if not order:
        order = db.session.execute(
            db.select(Order).where(Order.tracker_token == order_ref)
        ).scalar()
    if not order:
        app.logger.warning("Webhook unknown order ref: %s", order_ref)
        return {"status": "unknown order"}, 200

    # 7. Idempotency: Safepay may retry the same webhook
    if order.paid:
        return {"status": "already paid"}, 200

    # 8. Update order status based on status
    status_lower = str(status).lower() if status else ""
    if status_lower in ("paid", "succeeded", "completed", "authorized"):
        order.paid = True
        order.status = "paid"
        order.paid_at = datetime.utcnow()
        # Only clear cart when payment truly succeeds
        db.session.execute(
            db.delete(Cart).where(Cart.user_id == order.user_id)
        )
        db.session.commit()
        app.logger.info("Order %s marked as paid, cart cleared", order.order_ref)
    elif status_lower in ("failed", "declined", "cancelled", "canceled"):
        order.status = "failed" if "fail" in status_lower or "decline" in status_lower else "cancelled"
        db.session.commit()
        app.logger.info("Order %s marked as %s", order.order_ref, order.status)
    else:
        app.logger.warning("Unknown webhook status '%s' for order %s", status, order.order_ref)

    return {"status": "received"}, 200
    
#----------------------------------------------------------------------------------
if __name__ == "__main__":
    app.run(debug=True)
