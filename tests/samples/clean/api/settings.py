import os

DEBUG = os.environ.get("DEBUG") == "1"
SESSION_COOKIE_SECURE = True
CORS_ALLOWED_ORIGINS = ["https://shop.example"]
