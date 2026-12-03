import os
import time
import base64
import hmac
import hashlib
import json
import asyncio
from datetime import datetime, timezone, timedelta
from decimal import Decimal, ROUND_HALF_UP
import secrets
from dotenv import load_dotenv
from flask import (
    Flask, render_template, redirect, url_for,
    request, flash, abort, jsonify,
)
from flask_bootstrap import Bootstrap5
from flask_login import (
    UserMixin, LoginManager, login_user, logout_user,
    current_user, login_required,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import (
    Integer, String, Float, ForeignKey, DateTime, Boolean,
    UniqueConstraint,
)
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from werkzeug.security import generate_password_hash, check_password_hash
from wtforms import StringField, SubmitField, PasswordField
from wtforms.validators import DataRequired, Email, Length
from safepay_python.safepay import Safepay

load_dotenv()

app = Flask(__name__)

# -------------------------------- CONFIG --------------------------------
def get_db_uri() -> str:
    url = make_url(os.environ["DATABASE_URL"])
    url = url.set(drivername="postgresql+pg8000", query={})
    return url.render_as_string(hide_password=False)


_secret = os.getenv("CSRF")
assert _secret, "CSRF env var must be set to a strong random value"
app.config["SECRET_KEY"] = _secret
app.config["WTF_CSRF_TIME_LIMIT"] = None
app.config["SQLALCHEMY_DATABASE_URI"] = get_db_uri()
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "connect_args": {"ssl_context": True, "timeout": 30},
    "pool_size": 3,
    "max_overflow": 2,
    "pool_pre_ping": True,
    "pool_recycle": 300,
}
# Secure cookie flags (in production only; disable locally if using http://localhost)
if os.getenv("FLASK_ENV") == "production":
    app.config["SESSION_COOKIE_SECURE"] = True
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

csrf = CSRFProtect(app)
Bootstrap5(app)

# -------------------------------- PAYMENT GATEWAY --------------------------------
safepay = Safepay({
    "environment": os.getenv("SAFEPAY_ENV", "sandbox"),  # "production" at launch
    "apiKey": os.getenv("API_KEY"),
    "v1Secret": os.getenv("SECRET_API_KEY"),
    "webhookSecret": os.getenv("WEBHOOK_SECRET"),
})

# Safepay PKR is in paisa. Store prices as Rupees in DB, convert only at the gateway.
PKR_TO_PAISA = 100


def to_gateway_amount(rupees: float) -> int:
    """Convert Rupees to paisa using banker's-free rounding (half-up)."""
    d = Decimal(str(rupees))
    return int((d * PKR_TO_PAISA).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


# -------------------------------- FORMS --------------------------------
class RegisterForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired()])
    email = StringField("Email", validators=[DataRequired(), Email()])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8, max=128)])
    submit = SubmitField("Sign Me Up!")


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email()])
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
    __table_args__ = (UniqueConstraint("user_id", "product_id", name="uq_cart_user_product"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(250), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id"), nullable=False)
    qty: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    product: Mapped["Product"] = relationship("Product")


class Order(db.Model):
    """One row per checkout attempt. Source of truth for 'did the user pay?'."""
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)

    # Items snapshot: JSON string of [{name, price, product_id, qty}]
    items_json: Mapped[str] = mapped_column(String(4000), nullable=False)

    amount_rupees: Mapped[float] = mapped_column(Float, nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, default="PKR")

    tracker_token: Mapped[str] = mapped_column(String(200), nullable=True)
    order_ref: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)

    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    # pending | paid | failed | cancelled

    paid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    paid_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)


# NOTE: use Flask-Migrate / Alembic in production. create_all() is dev-only.
if os.getenv("FLASK_ENV") != "production":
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
    return json.dumps([
        {
            "name": i.name,
            "price": i.product.price,
            "product_id": i.product_id,
            "qty": i.qty or 1,
        }
        for i in items
    ])


def _find_order(order_ref: str, tracker: str | None = None):
    order = None
    if order_ref:
        order = db.session.execute(
            db.select(Order).where(Order.order_ref == order_ref)
        ).scalar()
    if order is None and tracker:
        order = db.session.execute(
            db.select(Order).where(Order.tracker_token == tracker)
        ).scalar()
    return order


def _extract_order_ref_from_request() -> str | None:
    """Safepay sends orderId (camelCase) or order_id (snake). Accept both."""
    return (
        request.values.get("order_id")
        or request.values.get("orderId")
        or request.values.get("order_ref")
        or request.args.get("order_ref")
    )


def _clear_cart_for_order(order: Order):
    """Clear only the product rows that belong to THIS order, not the user's whole cart."""
    try:
        items = json.loads(order.items_json or "[]")
    except json.JSONDecodeError:
        items = []
    product_ids = [it.get("product_id") for it in items if it.get("product_id")]
    if product_ids:
        db.session.execute(
            db.delete(Cart).where(
                Cart.user_id == order.user_id,
                Cart.product_id.in_(product_ids),
            )
        )
    else:
        # Fallback: clear the whole user cart (old orders without product_ids)
        db.session.execute(db.delete(Cart).where(Cart.user_id == order.user_id))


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


@app.route("/cart")
@login_required
def cart():
    items = get_cart_items()
    total = sum((item.product.price * (item.qty or 1)) for item in items)
    return render_template("cart.html", user=current_user, items=items, total=total)


@app.route("/cart/add/<int:item_id>", methods=["POST"])
@login_required
def add_to_cart(item_id):
    product = db.get_or_404(Product, item_id)
    existing = db.session.execute(
        db.select(Cart).where(
            Cart.user_id == current_user.id,
            Cart.product_id == product.id,
        )
    ).scalar()
    if existing:
        existing.qty = (existing.qty or 1) + 1
        flash(f"{product.title} quantity increased ✓")
    else:
        db.session.add(Cart(name=product.title, user_id=current_user.id,
                            product_id=product.id, qty=1))
        flash(f"{product.title} added to cart ✓")
    db.session.commit()
    return redirect(request.referrer or url_for("search"))


@app.route("/buy/<int:item_id>", methods=["POST"])
@login_required
def buy(item_id):
    """Add item to cart (if not already) then go straight to checkout."""
    product = db.get_or_404(Product, item_id)
    existing = db.session.execute(
        db.select(Cart).where(
            Cart.user_id == current_user.id,
            Cart.product_id == product.id,
        )
    ).scalar()
    if not existing:
        db.session.add(Cart(name=product.title, user_id=current_user.id,
                            product_id=product.id, qty=1))
        db.session.commit()
    return redirect(url_for("checkout"))


@app.route("/checkout")
@login_required
def checkout():
    items = get_cart_items()
    total = sum((item.product.price * (item.qty or 1)) for item in items)
    return render_template("checkout.html", items=items, total=total, user=current_user)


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

    total_rupees = sum((item.product.price * (item.qty or 1)) for item in items)
    # Collision-safe, unpredictable reference
    order_ref = f"ORDER-{current_user.id}-{secrets.token_hex(8)}"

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
            "cancelUrl": f"{base_url}{url_for('payment_cancel')}?order_ref={order_ref}",
            "redirectUrl": f"{base_url}{url_for('payment_success')}?order_ref={order_ref}",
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
def payment_success():
    """
    Safepay redirect handler. Does NOT mark orders paid — the webhook is the
    single source of truth. This route only shows a "pending" message, and
    optionally marks the order as 'paid' if the signature verifies AND the
    order is not already paid (belt-and-braces; webhook will confirm).
    """
    tracker = request.values.get("tracker")
    sig = request.values.get("sig")
    order_ref = _extract_order_ref_from_request()

    app.logger.info(
        "payment_success hit: order_ref=%s tracker=%s sig_present=%s form=%s",
        order_ref, tracker, bool(sig), dict(request.form),
    )

    order = _find_order(order_ref, tracker)
    if order is None:
        app.logger.warning("payment_success: order not found ref=%s tracker=%s",
                           order_ref, tracker)
        flash("Order not found.")
        return redirect(url_for("home"))

    # Ownership check: logged-in user must match, OR it must be a guest callback
    # validated by signature (we still verify signature below).
    if current_user.is_authenticated and order.user_id != current_user.id:
        app.logger.warning("payment_success: user mismatch on order %s", order.order_ref)
        abort(403)

    # Verify signature if present
    is_valid = False
    if sig and tracker:
        try:
            is_valid = safepay.is_signature_valid({"sig": sig, "tracker": tracker})
        except Exception:
            app.logger.exception("Safepay signature verification raised")

    # If verified and not yet paid, mark paid (webhook will be idempotent)
    if is_valid and not order.paid:
        order.paid = True
        order.status = "paid"
        order.paid_at = datetime.now(timezone.utc)
        _clear_cart_for_order(order)
        db.session.commit()
        app.logger.info("Order %s marked paid via redirect", order.order_ref)
        flash("Payment received. Thank you for your order!")
        return redirect(url_for("home"))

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
    order_ref = _extract_order_ref_from_request()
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


@app.route("/webhook", methods=["POST"])
@csrf.exempt
def webhook():
    # 1. Raw body must be read before any JSON parsing
    raw_body = request.get_data()
    signature = request.headers.get("x-sfpy-signature", "")
    timestamp = request.headers.get("x-sfpy-timestamp", "")

    app.logger.info(
        "Webhook received: sig_present=%s ts=%s body_len=%d",
        bool(signature), timestamp, len(raw_body),
    )

    # 2. Timestamp replay window: allow up to 24h for Safepay retries
    try:
        ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        if abs((now - ts).total_seconds()) > 24 * 3600:
            app.logger.warning("Webhook timestamp too old: %s", timestamp)
            return {"status": "stale timestamp"}, 400
    except (ValueError, TypeError):
        app.logger.warning("Invalid timestamp header: %s", timestamp)
        return {"status": "invalid timestamp"}, 400

    # 3. Signature verification: secret is Base64, signed message = timestamp + '.' + raw body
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
            "Webhook signature mismatch. expected=%s got=%s", expected, signature,
        )
        return {"status": "invalid signature"}, 400

    # 4. Signature valid → parse JSON
    data = request.get_json(silent=True) or {}
    app.logger.info("Safepay webhook verified: %s", data)

    notification = data.get("notification") or {}
    tracker = notification.get("tracker") or data.get("tracker")
    state = (notification.get("state") or data.get("state") or "").lower()

    if not tracker:
        app.logger.warning("Webhook missing tracker: %s", data)
        return {"status": "no tracker"}, 400

    order = db.session.execute(
        db.select(Order).where(Order.tracker_token == tracker)
    ).scalar()
    if not order:
        app.logger.warning("Webhook unknown tracker: %s", tracker)
        return {"status": "unknown order"}, 200  # 200 so Safepay stops retrying

    # 5. Idempotency
    if order.paid and state in ("paid", "succeeded", "completed", "authorized"):
        return {"status": "already paid"}, 200

    # 6. State transitions
    if state in ("paid", "succeeded", "completed", "authorized"):
        order.paid = True
        order.status = "paid"
        order.paid_at = datetime.now(timezone.utc)
        _clear_cart_for_order(order)
        db.session.commit()
        app.logger.info("Order %s marked paid via webhook, cart cleared", order.order_ref)
    elif state in ("failed", "declined"):
        order.status = "failed"
        db.session.commit()
        app.logger.info("Order %s marked failed", order.order_ref)
    elif state in ("cancelled", "canceled"):
        order.status = "cancelled"
        db.session.commit()
        app.logger.info("Order %s marked cancelled", order.order_ref)
    else:
        app.logger.warning("Unknown webhook state '%s' for order %s", state, order.order_ref)

    return {"status": "received"}, 200


# -------------------------------- SECURITY HEADERS --------------------------------
@app.after_request
def _add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


if __name__ == "__main__":
    app.run(debug=False)
