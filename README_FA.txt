راهنمای نصب روی PythonAnywhere

۱) از پروژه فعلی یک نسخه پشتیبان بگیر.
۲) محتوای این بسته را داخل /home/USERNAME/App (یا مسیر واقعی پوشه App) قرار بده.
۳) مطمئن شو فایل WSGI به app در app.py اشاره می‌کند. نمونه:
   import sys
   path = '/home/USERNAME/App'
   if path not in sys.path: sys.path.insert(0, path)
   from app import app as application
۴) در کنسول Bash:
   pip install --user -r /home/USERNAME/App/requirements.txt
۵) در Web tab، مسیر Working directory را روی پوشه App بگذار و Reload کن.
۶) سایت را باز کن. ورود اولیه: admin / admin
۷) بعد از ورود، از تنظیمات رمز عبور را به رمز قوی تغییر بده.

نکات:
- فایل‌های داده در پوشه data ساخته می‌شوند؛ به این پوشه دسترسی نوشتن بده.
- مقدار FLASK_SECRET_KEY را در محیط یا app.py به یک رشته تصادفی طولانی تغییر بده.
- این نسخه اعلان را با polling هر ۲۰ ثانیه، فقط وقتی صفحه باز است بررسی می‌کند. Service Worker اعلان را نمایش می‌دهد و کلیک روی اعلان سایت را باز می‌کند.
- اعلان قابل اتکا وقتی مرورگر/سایت کاملاً بسته است هنوز فعال نیست؛ برای آن باید Web Push با VAPID و یک سرویس ارسال/وظیفه زمان‌بندی‌شده تنظیم شود.
- JSON برای استفاده تک‌کاربره و حجم کم مناسب است؛ برای چند کاربر یا نوشتن هم‌زمان زیاد، SQLite بهتر است.
