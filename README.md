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

## Environment variables

See [`.env.example`](.env.example). Required: `SECRET_KEY`. In production also `DATABASE_URL`, `BASE_URL`, and the Safepay keys (`API_KEY`, `SECRET_API_KEY`, `WEBHOOK_SECRET`).

## Payments

Set `SAFEPAY_ENV=sandbox` and use Safepay's sandbox credentials to test.

## Project structure

```
main.py            Flask app: config, models, routes, payment handling
templates/         Jinja templates
static/            Images and assets
```


