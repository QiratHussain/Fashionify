"""Fashionify: a Flask e-commerce app with Safepay payments."""

import asyncio
import base64
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from urllib.parse import urljoin, urlparse

from dotenv import load_dotenv
from flask import (
    Flask, Response, abort, flash, redirect, render_template, request, url_for,
)
from flask_bootstrap import Bootstrap5
from flask_login import (
    LoginManager, UserMixin, current_user, login_required,
    login_user, logout_user,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFError, CSRFProtect
from flask_wtf.file import FileAllowed, FileField, FileRequired
from safepay_python.resources.payments import Payments
from safepay_python.safepay import Safepay
from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Integer, LargeBinary, Numeric, String,
    UniqueConstraint, inspect, text,
)
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from wtforms import DecimalField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, InputRequired, Length, NumberRange, Regexp

load_dotenv()

app = Flask(__name__)

# ------------------------------------------------------------------------------
# CONFIG
# ------------------------------------------------------------------------------

APP_ENV = (os.getenv("APP_ENV") or os.getenv("FLASK_ENV") or "development").lower()
# Vercel always sets VERCEL, so production hardening cannot be skipped by a
# forgotten environment variable.
IS_PROD = APP_ENV == "production" or bool(os.getenv("VERCEL"))

MAX_QTY_PER_ITEM = 20
# Uploaded product photos. The request limit sits above the image limit to leave room for
# multipart overhead, and below Vercel's 4.5 MB request body cap.
MAX_IMAGE_BYTES = 3 * 1024 * 1024
MAX_REQUEST_BYTES = 4 * 1024 * 1024
ALLOWED_IMAGE_EXTENSIONS = ["jpg", "jpeg", "png", "gif", "webp"]
WEBHOOK_TOLERANCE = timedelta(seconds=int(os.getenv("WEBHOOK_TOLERANCE_SECONDS", "900")))
PAID_STATES = {"paid", "succeeded", "completed", "authorized"}
FAILED_STATES = {"failed", "declined"}
CANCELLED_STATES = {"cancelled", "canceled"}

_secret = os.getenv("SECRET_KEY") or os.getenv("CSRF")  # "CSRF" kept for backwards compatibility
if not _secret:
    raise RuntimeError("SECRET_KEY (or legacy CSRF) env var must be set to a long random value")


def get_db_uri() -> str:
    raw = os.getenv("DATABASE_URL")
    if not raw:
        if IS_PROD:
            raise RuntimeError("DATABASE_URL must be set in production")
        return "sqlite:///fashionify.db"  # local development fallback (stored in instance/)
    url = make_url(raw)
    if url.get_backend_name() in ("postgresql", "postgres"):
        url = url.set(drivername="postgresql+pg8000", query={})
    return url.render_as_string(hide_password=False)


DB_URI = get_db_uri()

app.config.update(
    SECRET_KEY=_secret,
    WTF_CSRF_TIME_LIMIT=None,
    SQLALCHEMY_DATABASE_URI=DB_URI,
    MAX_CONTENT_LENGTH=MAX_REQUEST_BYTES,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PROD,
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SAMESITE="Lax",
    REMEMBER_COOKIE_SECURE=IS_PROD,
)

if DB_URI.startswith("postgresql"):
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "connect_args": {"ssl_context": True, "timeout": 30},
        "pool_size": 3,
        "max_overflow": 2,
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

if IS_PROD:
    # Trust one proxy hop (Vercel) for scheme and host.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

csrf = CSRFProtect(app)
Bootstrap5(app)


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    app.logger.warning(
        "CSRF failure on %s: %s (token_present=%s)",
        request.path, e.description, "csrf_token" in (request.form or {}),
    )
    return render_template("400.html", reason=e.description, user=current_user), 400


# ------------------------------------------------------------------------------
# MONEY HELPERS
# ------------------------------------------------------------------------------

TWO_PLACES = Decimal("0.01")
PKR_TO_PAISA = 100


def money(value) -> Decimal:
    """Convert any numeric value (Decimal, float, str) to a 2-place Decimal."""
    return Decimal(str(value)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def to_gateway_amount(rupees) -> int:
    """Convert rupees to the integer paisa amount Safepay expects."""
    return int((money(rupees) * PKR_TO_PAISA).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def cart_total(items) -> Decimal:
    return sum((money(i.product.price) * (i.qty or 1) for i in items), Decimal("0.00"))


# ------------------------------------------------------------------------------
# PAYMENT GATEWAY
# ------------------------------------------------------------------------------

safepay = Safepay({
    "environment": os.getenv("SAFEPAY_ENV", "sandbox"),
    "apiKey": os.getenv("API_KEY"),
    "v1Secret": os.getenv("SECRET_API_KEY"),
    "webhookSecret": os.getenv("WEBHOOK_SECRET"),
})


def create_safepay_payment(details: dict) -> dict:
    """Start a Safepay payment and return its response.

    The SDK's own safepay.set_payment_details() calls asyncio.get_event_loop(), which raises
    "There is no current event loop" on Python 3.14+. This runs the same SDK call on a fresh
    event loop instead, which works on every Python version.
    """
    return asyncio.run(Payments(safepay.config).create_payment(details))


def base_url() -> str:
    """Public base URL used in payment redirects (not derived from the Host header if BASE_URL is set)."""
    return (os.getenv("BASE_URL") or request.host_url).rstrip("/")


# ------------------------------------------------------------------------------
# FORMS
# ------------------------------------------------------------------------------

class RegisterForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired(), Length(max=250)])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=250)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8, max=128)])
    submit = SubmitField("Sign Me Up!")


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=250)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Login!")


class ShippingForm(FlaskForm):
    full_name = StringField("Full name", validators=[DataRequired(), Length(max=120)])
    phone = StringField(
        "Phone number",
        validators=[
            DataRequired(),
            Length(max=20),
            Regexp(r"^\+?[0-9][0-9\s\-]{6,18}$", message="Enter a valid phone number."),
        ],
    )
    address = StringField("Street address", validators=[DataRequired(), Length(max=250)])
    city = StringField("City", validators=[DataRequired(), Length(max=80)])
    submit = SubmitField("Continue to payment")


class SellForm(FlaskForm):
    image = FileField(
        "Product image",
        validators=[
            FileRequired(message="Please choose an image."),
            FileAllowed(ALLOWED_IMAGE_EXTENSIONS, "Only JPG, PNG, GIF or WebP images are allowed."),
        ],
    )
    title = StringField("Product name", validators=[DataRequired(), Length(max=50)])
    price = DecimalField(
        "Price (Rs)",
        places=2,
        validators=[
            InputRequired(),
            NumberRange(min=Decimal("0.01"), max=Decimal("99999999.99"),
                        message="Enter a price between 0.01 and 99,999,999.99."),
        ],
    )
    submit = SubmitField("Add product")


# ------------------------------------------------------------------------------
# DATABASE
# ------------------------------------------------------------------------------

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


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

    products: Mapped[list["Product"]] = relationship("Product", back_populates="seller")


class Product(db.Model):
    __tablename__ = "products"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(50), nullable=False)
    img_url: Mapped[str] = mapped_column(String(500), nullable=False)
    price: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    # Nullable: products that existed before sellers were tracked have no owner.
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)

    seller: Mapped["User | None"] = relationship("User", back_populates="products")


class ProductImage(db.Model):
    """Uploaded product photos live in the database because Vercel's filesystem is read-only.
    `Product.img_url` points at the /product-image/<id> route that serves them."""
    __tablename__ = "product_images"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    content_type: Mapped[str] = mapped_column(String(50), nullable=False)
    data: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Cart(db.Model):
    __tablename__ = "cart_items"
    __table_args__ = (UniqueConstraint("user_id", "product_id", name="uq_cart_user_product"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id"), nullable=False)
    qty: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    product: Mapped["Product"] = relationship("Product")

    @property
    def name(self) -> str:
        # Kept so existing templates that use `item.name` keep working.
        return self.product.title


class Order(db.Model):
    __tablename__ = "orders"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    amount_rupees: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, default="PKR")
    tracker_token: Mapped[str] = mapped_column(String(200), nullable=True, index=True)
    order_ref: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    paid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    paid_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)

    ship_name: Mapped[str] = mapped_column(String(120), nullable=True)
    ship_phone: Mapped[str] = mapped_column(String(20), nullable=True)
    ship_address: Mapped[str] = mapped_column(String(250), nullable=True)
    ship_city: Mapped[str] = mapped_column(String(80), nullable=True)

    items: Mapped[list["OrderItem"]] = relationship(
        "OrderItem", back_populates="order", cascade="all, delete-orphan"
    )


class OrderItem(db.Model):
    """Price and title are copied at purchase time so later catalog edits never change past orders."""
    __tablename__ = "order_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    order_id: Mapped[int] = mapped_column(
        ForeignKey("orders.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[int] = mapped_column(Integer, nullable=True)
    title: Mapped[str] = mapped_column(String(50), nullable=False)
    unit_price: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    qty: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    order: Mapped["Order"] = relationship("Order", back_populates="items")


# Creates any MISSING tables on startup. It never drops tables or touches existing data,
# so after deleting tables in Neon the app recreates them on the next start.
# (It does not alter existing tables: if you change a model later, use a migration tool.)
def _ensure_product_owner_column() -> None:
    """create_all() never alters existing tables, so a products table created before owners
    were tracked needs the user_id column added once. Safe to run on every start."""
    insp = inspect(db.engine)
    if "products" in insp.get_table_names():
        columns = {c["name"] for c in insp.get_columns("products")}
        if "user_id" not in columns:
            db.session.execute(text("ALTER TABLE products ADD COLUMN user_id INTEGER REFERENCES users(id)"))
            db.session.commit()


with app.app_context():
    try:
        db.create_all()
        _ensure_product_owner_column()
    except Exception:
        app.logger.exception("db.create_all() failed; check DATABASE_URL and database access")


# ------------------------------------------------------------------------------
# LOGIN MANAGER
# ------------------------------------------------------------------------------

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

# Used to equalise response time when the email does not exist.
_DUMMY_HASH = generate_password_hash("not-a-real-password")


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------------------
# HELPERS
# ------------------------------------------------------------------------------

def get_cart_items():
    return db.session.execute(
        db.select(Cart).where(Cart.user_id == current_user.id).order_by(Cart.id)
    ).scalars().all()


def _is_safe_next(target: str | None) -> bool:
    """Only allow same-site relative paths (blocks //evil.com, /\\evil.com, absolute URLs)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    host = urlparse(request.host_url)
    resolved = urlparse(urljoin(request.host_url, target))
    return resolved.scheme in ("http", "https") and resolved.netloc == host.netloc


def _redirect_back(default_endpoint: str):
    ref = request.referrer
    if ref and urlparse(ref).netloc == urlparse(request.host_url).netloc:
        return redirect(ref)
    return redirect(url_for(default_endpoint))


def _detect_image_type(data: bytes) -> str | None:
    """Identify an image by its first bytes, so a renamed file can't pass as a picture."""
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _find_order(order_ref, tracker=None):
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


def _extract_order_ref_from_request():
    return (
        request.values.get("order_id")
        or request.values.get("orderId")
        or request.values.get("order_ref")
    )


def _clear_cart_for_order(order):
    product_ids = [it.product_id for it in order.items if it.product_id]
    if product_ids:
        db.session.execute(
            db.delete(Cart).where(Cart.user_id == order.user_id, Cart.product_id.in_(product_ids))
        )
    else:
        db.session.execute(db.delete(Cart).where(Cart.user_id == order.user_id))


def _mark_paid(order) -> bool:
    """Idempotently mark an order as paid. Returns True only if this call changed it."""
    if order.paid:
        return False
    order.paid = True
    order.status = "paid"
    order.paid_at = utcnow()
    _clear_cart_for_order(order)
    db.session.commit()
    return True


def _add_to_cart(product) -> None:
    """Add a product or bump its quantity. Safe against double-click races."""
    for _attempt in range(2):
        existing = db.session.execute(
            db.select(Cart).where(Cart.user_id == current_user.id, Cart.product_id == product.id)
        ).scalar()
        if existing:
            if (existing.qty or 1) >= MAX_QTY_PER_ITEM:
                flash(f"You can order at most {MAX_QTY_PER_ITEM} of the same item.")
                return
            existing.qty = (existing.qty or 1) + 1
            message = f"{product.title} quantity increased ✓"
        else:
            db.session.add(Cart(user_id=current_user.id, product_id=product.id, qty=1))
            message = f"{product.title} added to cart ✓"
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()  # another request inserted the row first; retry as an increment
            continue
        flash(message)
        return


def _get_own_cart_item(item_id):
    return db.session.execute(
        db.select(Cart).where(Cart.id == item_id, Cart.user_id == current_user.id)
    ).scalar()


# ------------------------------------------------------------------------------
# ROUTES: STOREFRONT & AUTH
# ------------------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html", user=current_user)


@app.route("/signup", methods=["POST", "GET"])
def signup():
    reg_form = RegisterForm()
    if reg_form.validate_on_submit():
        email = reg_form.email.data.strip().lower()
        if db.session.execute(db.select(User).where(User.email == email)).scalar():
            flash("User already present. Try logging in.")
            return redirect(url_for("login"))

        new_user = User(
            name=reg_form.name.data.strip(),
            email=email,
            password=generate_password_hash(reg_form.password.data),
        )
        db.session.add(new_user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("User already present. Try logging in.")
            return redirect(url_for("login"))
        login_user(new_user)
        return redirect(url_for("home"))
    return render_template("signup.html", user=current_user, form=reg_form)


@app.route("/login", methods=["POST", "GET"])
def login():
    login_form = LoginForm()
    if login_form.validate_on_submit():
        email = login_form.email.data.strip().lower()
        user = db.session.execute(db.select(User).where(User.email == email)).scalar()

        password_ok = check_password_hash(
            user.password if user else _DUMMY_HASH, login_form.password.data
        )
        if user is None or not password_ok:
            # One message for both cases so the form can't be used to discover registered emails.
            flash("Invalid email or password.")
        else:
            login_user(user)
            next_url = request.args.get("next")
            return redirect(next_url if _is_safe_next(next_url) else url_for("home"))
    return render_template("login.html", user=current_user, form=login_form)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    # GET is kept so existing nav links keep working. Prefer a POST form with a CSRF token in templates.
    logout_user()
    return redirect(url_for("home"))


@app.route("/search")
def search():
    searched_item = request.args.get("search", "").strip()[:100]
    products_list = db.session.execute(
        db.select(Product)
        .where(Product.title.ilike(f"%{_like_escape(searched_item)}%", escape="\\"))
        .order_by(Product.title)
        .limit(100)
    ).scalars().all()
    return render_template(
        "product.html", user=current_user, product_name=searched_item, items=products_list
    )


# ------------------------------------------------------------------------------
# ROUTES: SELLING
# ------------------------------------------------------------------------------

@app.route("/sell", methods=["GET", "POST"])
@login_required
def sell():
    form = SellForm()
    if form.validate_on_submit():
        data = form.image.data.read(MAX_IMAGE_BYTES + 1)
        content_type = _detect_image_type(data)

        if len(data) > MAX_IMAGE_BYTES:
            form.image.errors.append(f"Image must be under {MAX_IMAGE_BYTES // (1024 * 1024)} MB.")
        elif content_type is None:
            form.image.errors.append("That file is not a valid JPG, PNG, GIF or WebP image.")
        else:
            try:
                image = ProductImage(content_type=content_type, data=data)
                db.session.add(image)
                db.session.flush()  # assigns image.id so the URL can be built
                db.session.add(Product(
                    user_id=current_user.id,
                    title=form.title.data.strip(),
                    img_url=url_for("product_image", image_id=image.id),
                    price=money(form.price.data),
                ))
                db.session.commit()
            except Exception:
                db.session.rollback()
                app.logger.exception("Could not save product for user %s", current_user.id)
                flash("Could not add your product. Please try again.")
            else:
                flash("Product added ✓")
                return redirect(url_for("home"))
    return render_template("sell.html", user=current_user, form=form)


@app.route("/product-image/<int:image_id>")
def product_image(image_id):
    image = db.get_or_404(ProductImage, image_id)
    response = Response(image.data, mimetype=image.content_type)
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response


# ------------------------------------------------------------------------------
# ROUTES: CART
# ------------------------------------------------------------------------------

@app.route("/cart")
@login_required
def cart():
    items = get_cart_items()
    return render_template("cart.html", user=current_user, items=items, total=cart_total(items))


@app.route("/cart/add/<int:item_id>", methods=["POST"])
@login_required
def add_to_cart(item_id):
    product = db.get_or_404(Product, item_id)
    _add_to_cart(product)
    return _redirect_back("search")


@app.route("/cart/increase/<int:item_id>", methods=["POST"])
@login_required
def increase_qty(item_id):
    item = _get_own_cart_item(item_id)
    if item:
        if (item.qty or 1) >= MAX_QTY_PER_ITEM:
            flash(f"You can order at most {MAX_QTY_PER_ITEM} of the same item.")
        else:
            item.qty = (item.qty or 1) + 1
            db.session.commit()
    return redirect(url_for("cart"))


@app.route("/cart/decrease/<int:item_id>", methods=["POST"])
@login_required
def decrease_qty(item_id):
    item = _get_own_cart_item(item_id)
    if item:
        if (item.qty or 1) > 1:
            item.qty -= 1
        else:
            db.session.delete(item)
        db.session.commit()
    return redirect(url_for("cart"))


@app.route("/cart/remove/<int:item_id>", methods=["POST"])
@login_required
def remove_from_cart(item_id):
    item = _get_own_cart_item(item_id)
    if item:
        db.session.delete(item)
        db.session.commit()
        flash("Item removed from cart.")
    return redirect(url_for("cart"))


@app.route("/buy/<int:item_id>", methods=["GET", "POST"])
@login_required
def buy(item_id):
    """Add an item to the cart (if absent) and go straight to checkout.

    GET is allowed so the login redirect (/login?next=/buy/N) lands back here.
    Because a GET that changes state can be triggered from another site
    (e.g. an <img> tag), browsers that report Sec-Fetch-Site: cross-site are
    redirected without changing the cart.
    """
    product = db.get_or_404(Product, item_id)

    if request.method == "GET" and request.headers.get("Sec-Fetch-Site") == "cross-site":
        return redirect(url_for("search"))

    existing = db.session.execute(
        db.select(Cart).where(Cart.user_id == current_user.id, Cart.product_id == product.id)
    ).scalar()
    if not existing:
        _add_to_cart(product)
    return redirect(url_for("checkout"))


@app.route("/checkout")
@login_required
def checkout():
    items = get_cart_items()
    return render_template("checkout.html", items=items, total=cart_total(items), user=current_user)


# ------------------------------------------------------------------------------
# ROUTES: SHIPPING & PAYMENT
# ------------------------------------------------------------------------------

@app.route("/shipping")
@login_required
def shipping():
    items = get_cart_items()
    if not items:
        flash("Your cart is empty.")
        return redirect(url_for("checkout"))
    form = ShippingForm(full_name=current_user.name)
    return render_template(
        "shipping.html", user=current_user, form=form, items=items, total=cart_total(items)
    )


@app.route("/pay", methods=["POST"])
@login_required
def pay():
    items = get_cart_items()
    if not items:
        flash("Your cart is empty.")
        return redirect(url_for("checkout"))

    total = cart_total(items)

    # The existing checkout page posts here without shipping details:
    # send the customer to the shipping step first.
    if request.form.get("address") is None:
        return redirect(url_for("shipping"))

    form = ShippingForm()
    if not form.validate_on_submit():
        return render_template("shipping.html", user=current_user, form=form, items=items, total=total)

    if total <= 0:
        flash("Your order total is invalid.")
        return redirect(url_for("checkout"))

    order_ref = f"ORDER-{current_user.id}-{secrets.token_hex(8)}"
    order = Order(
        user_id=current_user.id,
        amount_rupees=total,
        order_ref=order_ref,
        ship_name=form.full_name.data.strip(),
        ship_phone=form.phone.data.strip(),
        ship_address=form.address.data.strip(),
        ship_city=form.city.data.strip(),
        items=[
            OrderItem(
                product_id=i.product_id,
                title=i.product.title,
                unit_price=money(i.product.price),
                qty=i.qty or 1,
            )
            for i in items
        ],
    )
    db.session.add(order)
    db.session.commit()

    try:
        payment_response = create_safepay_payment({
            "amount": to_gateway_amount(total),
            "currency": "PKR",
        })
        token = payment_response["data"]["token"]
    except Exception:
        order.status = "failed"
        db.session.commit()
        app.logger.exception("Safepay set_payment_details failed for %s", order_ref)
        flash("Could not start payment. Please try again.")
        return redirect(url_for("checkout"))

    order.tracker_token = token
    db.session.commit()

    root = base_url()
    try:
        checkout_url = safepay.get_checkout_url({
            "beacon": token,
            "cancelUrl": f"{root}{url_for('payment_cancel')}?order_ref={order_ref}",
            "redirectUrl": f"{root}{url_for('payment_success')}?order_ref={order_ref}",
            "orderId": order_ref,
            "source": "custom",
            "webhooks": True,
        })
    except Exception:
        order.status = "failed"
        db.session.commit()
        app.logger.exception("Safepay get_checkout_url failed for %s", order_ref)
        flash("Could not start payment. Please try again.")
        return redirect(url_for("checkout"))

    return redirect(checkout_url)


@app.route("/payment/success", methods=["GET", "POST"])
@csrf.exempt
def payment_success():
    tracker = request.values.get("tracker")
    sig = request.values.get("sig")
    order = _find_order(_extract_order_ref_from_request(), tracker)

    if order is None:
        flash("Order not found.")
        return redirect(url_for("home"))

    if current_user.is_authenticated and order.user_id != current_user.id:
        abort(403)

    is_valid = False
    if sig and tracker and tracker == order.tracker_token:
        try:
            is_valid = safepay.is_signature_valid({"sig": sig, "tracker": tracker})
        except Exception:
            app.logger.exception("Safepay signature verification raised")

    if is_valid:
        _mark_paid(order)
        flash("Payment received. Thank you for your order!")
    else:
        flash("Payment submitted. Your order will be confirmed once Safepay notifies us.")
    return redirect(url_for("home"))


@app.route("/payment/cancel", methods=["GET", "POST"])
@csrf.exempt
@login_required
def payment_cancel():
    order_ref = _extract_order_ref_from_request()
    if order_ref:
        order = db.session.execute(
            db.select(Order).where(Order.order_ref == order_ref, Order.user_id == current_user.id)
        ).scalar()
        if order and order.status == "pending":
            order.status = "cancelled"
            db.session.commit()
    flash("Payment cancelled.")
    return redirect(url_for("checkout"))


@app.route("/webhook", methods=["POST"])
@csrf.exempt
def webhook():
    app.logger.warning(
    "WEBHOOK DEBUG: ts=%r sig=%r body=%r",
    request.headers.get("x-sfpy-timestamp"),
    request.headers.get("x-sfpy-signature"),
    request.get_data(as_text=True)[:500]
)
    raw_body = request.get_data()
    signature = request.headers.get("x-sfpy-signature", "")
    timestamp = request.headers.get("x-sfpy-timestamp", "")

    try:
        ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if abs(utcnow() - ts) > WEBHOOK_TOLERANCE:
            return {"status": "stale timestamp"}, 400
    except (ValueError, TypeError):
        return {"status": "invalid timestamp"}, 400

    webhook_secret = os.getenv("WEBHOOK_SECRET")
    if not webhook_secret:
        app.logger.error("WEBHOOK_SECRET is not configured")
        return {"status": "error"}, 500

    try:
        secret = base64.b64decode(webhook_secret)
        mac = hmac.new(secret, digestmod=hashlib.sha256)
        mac.update(timestamp.encode())
        mac.update(b".")
        mac.update(raw_body)
        expected = "sha256=" + mac.hexdigest()
    except Exception:
        app.logger.exception("Webhook signature computation failed")
        return {"status": "error"}, 400

    if not hmac.compare_digest(expected, signature):
        return {"status": "invalid signature"}, 400

    data = request.get_json(silent=True) or {}
    notification = data.get("notification") or {}
    tracker = notification.get("tracker") or data.get("tracker")
    state = (notification.get("state") or data.get("state") or "").lower()

    if not tracker:
        return {"status": "no tracker"}, 400

    order = db.session.execute(db.select(Order).where(Order.tracker_token == tracker)).scalar()
    if not order:
        return {"status": "unknown order"}, 200

    if state in PAID_STATES:
        if not _mark_paid(order):
            return {"status": "already paid"}, 200
    elif order.paid:
        # Never downgrade an order that has already been paid.
        return {"status": "ignored"}, 200
    elif state in FAILED_STATES:
        order.status = "failed"
        db.session.commit()
    elif state in CANCELLED_STATES:
        order.status = "cancelled"
        db.session.commit()

    return {"status": "received"}, 200


# ------------------------------------------------------------------------------
# RESPONSE HOOKS & ERRORS
# ------------------------------------------------------------------------------

@app.after_request
def _add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if IS_PROD:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.errorhandler(413)
def handle_too_large(e):
    flash(f"That upload is too large. Images must be under {MAX_IMAGE_BYTES // (1024 * 1024)} MB.")
    return redirect(url_for("sell"))


@app.errorhandler(500)
def handle_500(e):
    db.session.rollback()
    app.logger.exception("Unhandled 500 on %s", request.path)
    return render_template("500.html", user=current_user), 500


if __name__ == "__main__":
    app.run(debug=False)
