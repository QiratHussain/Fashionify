# Fashionify

A fashion e-commerce web app built with Flask. Customers can browse and search products, manage a cart, enter shipping details, and pay online through [Safepay](https://getsafepay.com).

**Live demo:** https://fashionify-theta.vercel.app

## Features

- Account signup and login with hashed passwords and CSRF protection
- Product search and per-user shopping cart with quantity controls
- "Buy now" shortcut that goes straight to checkout
- Shipping details collected before payment
- Safepay checkout with signature-verified redirect and HMAC-verified webhooks
- Orders store a snapshot of each item's title and price at purchase time

## Tech stack

Flask, Flask-SQLAlchemy (PostgreSQL via pg8000, SQLite for local development), Flask-Login, Flask-WTF, Bootstrap-Flask, Safepay Python SDK. Deployed on Vercel.

## Run locally

```bash
git clone https://github.com/QiratHussain/Fashionify.git
cd Fashionify
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # then set SECRET_KEY (and Safepay keys to test payments)
python main.py
```

Open http://127.0.0.1:5000. With no `DATABASE_URL`, the app creates a local SQLite database in `instance/`.

## Environment variables

See [`.env.example`](.env.example). Required: `SECRET_KEY`. In production also `DATABASE_URL`, `BASE_URL`, and the Safepay keys (`API_KEY`, `SECRET_API_KEY`, `WEBHOOK_SECRET`).

## Database setup

Tables are created automatically on startup if they are missing. To reset the database, delete the tables in your database console and restart the app. Existing tables are never altered or dropped by the app.

## Payments

Set `SAFEPAY_ENV=sandbox` and use Safepay's sandbox credentials to test. Point your Safepay webhook at `https://<your-domain>/webhook`.

## Project structure

```
main.py            Flask app: config, models, routes, payment handling
templates/         Jinja templates
static/            Images and assets
```

## Known limitations / roadmap

- No admin area: products are currently added directly in the database
- No product variants (size, colour) or stock tracking
- No order history page or confirmation emails
- No login rate limiting
- No automated tests

## License

Add a license of your choice (for example MIT) before accepting contributions.
