"""Shared Store API for Reminder Android. Personal reminders are never sent here."""
from flask import Blueprint, request, jsonify, current_app
from functools import wraps
from pathlib import Path
from datetime import date, datetime, timezone
from urllib.parse import unquote
import hashlib, secrets
import sqlite3, os, re

store_api = Blueprint('store_api', __name__, url_prefix='/api/v1')
API_VERSION = '3.0.9'
CORS_HEADERS = 'Content-Type, Authorization, X-Idempotency-Key, X-Store-Code, X-Store-Name'
DEFAULT_STORE_CODE = 'iborn'
STORE_CODE_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{1,39}$')


def master_tokens():
    """Admin tokens from the environment; they can issue and revoke per-person
    tokens. An empty set only disables the master role, not the per-person
    tokens that already exist in the database."""
    raw = os.environ.get('REMINDER_API_TOKENS', '')
    return {t.strip() for t in raw.split(',') if t.strip()}


def token_fingerprint(raw):
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def bearer_token():
    header = request.headers.get('Authorization', '')
    return header[7:].strip() if header[:7].lower() == 'bearer ' else ''


@store_api.before_request
def answer_cors_preflight():
    """The Android WebView and browser preview call this API cross-origin."""
    if request.method == 'OPTIONS':
        return ('', 204)
    return None


@store_api.after_request
def add_cors_headers(response):
    # No cookies are used, so a wildcard origin is safe.
    response.headers['Access-Control-Allow-Origin'] = '*'
    response.headers['Access-Control-Allow-Headers'] = CORS_HEADERS
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, PATCH, DELETE, OPTIONS'
    response.headers['Access-Control-Max-Age'] = '86400'
    return response


@store_api.get('/health')
def health():
    try:
        with connect() as c:
            c.execute('SELECT 1').fetchone()
            personal = c.execute('SELECT COUNT(*) n FROM api_tokens WHERE active=1').fetchone()['n']
        return jsonify(ok=True, service='reminder-store-api', version=API_VERSION,
                       auth={'master_configured': bool(master_tokens()), 'personal_tokens': personal})
    except Exception:
        return jsonify(ok=False, error='database_unavailable'), 503


def db_path():
    return os.environ.get('REMINDER_DB_PATH', str(Path(current_app.root_path) / 'data' / 'reminder_store.sqlite3'))


def connect():
    path = db_path()
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db


def init_store_db():
    with connect() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL,
          password_hash TEXT NOT NULL DEFAULT '',
          active INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS stores(
          id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
        CREATE TABLE IF NOT EXISTS products(
          id INTEGER PRIMARY KEY, store_id INTEGER REFERENCES stores(id),
          name TEXT NOT NULL, barcode TEXT DEFAULT '',
          brand TEXT DEFAULT '', product_type TEXT DEFAULT '',
          category_id INTEGER REFERENCES categories(id), created_by INTEGER REFERENCES users(id),
          created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS batches(
          id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
          quantity INTEGER NOT NULL DEFAULT 0 CHECK(quantity>=0), expiry_date TEXT NOT NULL,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS batch_inventory_checks(
          id INTEGER PRIMARY KEY, batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
          user_id INTEGER NOT NULL REFERENCES users(id), counted_quantity INTEGER NOT NULL CHECK(counted_quantity>=0),
          checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX IF NOT EXISTS idx_inventory_checks_batch ON batch_inventory_checks(batch_id, checked_at DESC);
        CREATE TABLE IF NOT EXISTS api_idempotency(
          idem_key TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          response_body TEXT NOT NULL, status_code INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          PRIMARY KEY(idem_key,user_id));
        CREATE TABLE IF NOT EXISTS stock_movements(
          id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
          kind TEXT NOT NULL CHECK(kind IN ('in','out')), quantity INTEGER NOT NULL CHECK(quantity>0),
          note TEXT DEFAULT '', moved_on TEXT NOT NULL,
          created_by INTEGER REFERENCES users(id), created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS transfers(
          id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
          kind TEXT NOT NULL CHECK(kind IN ('in','out')), quantity INTEGER NOT NULL CHECK(quantity>0),
          branch_no TEXT DEFAULT '', transfer_date TEXT NOT NULL,
          created_by INTEGER REFERENCES users(id), created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX IF NOT EXISTS idx_transfers_product ON transfers(product_id);
        CREATE INDEX IF NOT EXISTS idx_transfers_date ON transfers(transfer_date);
        CREATE TABLE IF NOT EXISTS price_checks(
          id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
          shelf_price INTEGER NOT NULL CHECK(shelf_price>=0), cash_price INTEGER NOT NULL CHECK(cash_price>=0),
          note TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','open','closed')),
          checked_on TEXT NOT NULL, created_by INTEGER REFERENCES users(id),
          closed_by INTEGER REFERENCES users(id), created_at TEXT DEFAULT CURRENT_TIMESTAMP, closed_at TEXT,
          reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL, reviewed_at TEXT DEFAULT NULL);
        CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY, store_id INTEGER REFERENCES stores(id),
          user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
          action TEXT NOT NULL, detail TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS api_tokens(
          id INTEGER PRIMARY KEY, label TEXT DEFAULT '',
          token_hash TEXT UNIQUE NOT NULL,
          store_id INTEGER REFERENCES stores(id),
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, last_used_at TEXT);
        CREATE INDEX IF NOT EXISTS idx_batches_expiry ON batches(expiry_date);
        CREATE INDEX IF NOT EXISTS idx_movements_product ON stock_movements(product_id,moved_on);
        CREATE INDEX IF NOT EXISTS idx_price_checks_status ON price_checks(status,checked_on);
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
        CREATE TABLE IF NOT EXISTS notifications(
          id INTEGER PRIMARY KEY, store_id INTEGER REFERENCES stores(id),
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          type TEXT NOT NULL, title TEXT NOT NULL, body TEXT DEFAULT '',
          read_at TEXT DEFAULT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(user_id, read_at) WHERE read_at IS NULL;
        ''')
        # Direct access requests (3.0.9): a person asks from the token gate with
        # a username and store code; the manager approves, and the raw key is
        # held only until the requester's app claims it.
        c.executescript('''
        CREATE TABLE IF NOT EXISTS access_requests(
          id TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', store_code TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','claimed')),
          token_hash TEXT DEFAULT '', token_plain TEXT DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, decided_at TEXT);
        CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests(status, created_at DESC);
        ''')
        # Audit rows record which access key (username) made the change (3.0.9).
        au_cols = [row['name'] for row in c.execute('PRAGMA table_info(audit_log)').fetchall()]
        if 'actor' not in au_cols:
            c.execute("ALTER TABLE audit_log ADD COLUMN actor TEXT DEFAULT ''")
        # Multi-store support: every data row belongs to a store workspace.
        default_code = os.environ.get('REMINDER_DEFAULT_STORE_CODE', DEFAULT_STORE_CODE).strip().lower()
        if not STORE_CODE_RE.match(default_code):
            default_code = DEFAULT_STORE_CODE
        store_row = c.execute('SELECT id FROM stores WHERE code=?', (default_code,)).fetchone()
        if not store_row:
            c.execute('INSERT INTO stores(code,name) VALUES(?,?)', (default_code, 'فروشگاه اصلی'))
            store_row = c.execute('SELECT id FROM stores WHERE code=?', (default_code,)).fetchone()
        default_store_id = store_row['id']
        for table in ('audit_log', 'notifications'):
            cols = [row['name'] for row in c.execute(f'PRAGMA table_info({table})').fetchall()]
            if 'store_id' not in cols:
                c.execute(f'ALTER TABLE {table} ADD COLUMN store_id INTEGER REFERENCES stores(id)')
            c.execute(f'UPDATE {table} SET store_id=? WHERE store_id IS NULL', (default_store_id,))
        c.execute('CREATE INDEX IF NOT EXISTS idx_audit_store ON audit_log(store_id, id DESC)')
        c.execute('CREATE INDEX IF NOT EXISTS idx_notifications_store ON notifications(store_id, user_id, created_at DESC)')
        # Management-only build: keep a single active store account.
        c.execute("UPDATE users SET active=0 WHERE active=1 AND id NOT IN (SELECT MIN(id) FROM users WHERE active=1)")
        # Add review tracking to price_checks for the price approval workflow.
        pc_cols = [row['name'] for row in c.execute('PRAGMA table_info(price_checks)').fetchall()]
        if 'reviewed_by' not in pc_cols:
            c.execute("ALTER TABLE price_checks ADD COLUMN reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL")
        if 'reviewed_at' not in pc_cols:
            c.execute("ALTER TABLE price_checks ADD COLUMN reviewed_at TEXT DEFAULT NULL")
        # Ensure existing 'open' price checks are treated as pending for the new workflow.
        c.execute("UPDATE price_checks SET status='pending' WHERE status='open'")
        # Add brand and product_type to products created before 3.0.2.
        pd_cols = [row['name'] for row in c.execute('PRAGMA table_info(products)').fetchall()]
        if 'brand' not in pd_cols:
            c.execute("ALTER TABLE products ADD COLUMN brand TEXT DEFAULT ''")
        if 'product_type' not in pd_cols:
            c.execute("ALTER TABLE products ADD COLUMN product_type TEXT DEFAULT ''")
        # Shared product catalog (3.0.3): every store sees the same products;
        # only batches, movements, transfers and price checks are per store.
        # First each child table learns about its store, then the catalog
        # itself is released from store ownership.
        for table in ('batches', 'stock_movements', 'transfers', 'price_checks'):
            cols = [row['name'] for row in c.execute(f'PRAGMA table_info({table})').fetchall()]
            if 'store_id' not in cols:
                c.execute(f'ALTER TABLE {table} ADD COLUMN store_id INTEGER REFERENCES stores(id)')
            c.execute(f'''UPDATE {table} SET store_id=(SELECT p.store_id FROM products p WHERE p.id={table}.product_id)
              WHERE store_id IS NULL''')
        c.execute('UPDATE products SET store_id=NULL')


def valid_date(value):
    try:
        date.fromisoformat(str(value))
        return len(str(value)) == 10
    except (TypeError, ValueError):
        return False


def default_store_user():
    """The app has no login; one implicit store owner holds all the data."""
    with connect() as c:
        user = c.execute(
            "SELECT * FROM users WHERE active=1 ORDER BY id LIMIT 1").fetchone()
        if user:
            return user
        user = c.execute("SELECT * FROM users ORDER BY id LIMIT 1").fetchone()
        if user:
            c.execute("UPDATE users SET active=1 WHERE id=?", (user['id'],))
            return c.execute("SELECT * FROM users WHERE id=?", (user['id'],)).fetchone()
        cols = [row['name'] for row in c.execute('PRAGMA table_info(users)').fetchall()]
        fields = ['username', 'display_name', 'password_hash']
        values = ['store', 'مدیر فروشگاه', '']
        if 'role' in cols:
            fields.append('role')
            values.append('manager')
        placeholders = ','.join('?' for _ in fields)
        c.execute("INSERT INTO users({}) VALUES({})".format(','.join(fields), placeholders), values)
        return c.execute("SELECT * FROM users WHERE username='store'").fetchone()


def current_user():
    return default_store_user()


def normalize_store_code(value):
    code = str(value or '').strip().lower()
    return code if STORE_CODE_RE.match(code) else ''


def requested_store_code():
    raw = request.headers.get('X-Store-Code') or request.args.get('store') or DEFAULT_STORE_CODE
    return normalize_store_code(raw) or DEFAULT_STORE_CODE


def resolve_store(create=True, name=''):
    """Map the X-Store-Code header to a store workspace, creating it when needed."""
    code = requested_store_code()
    requested_name = unquote(str(name or request.headers.get('X-Store-Name') or '')).strip()[:80]
    with connect() as c:
        row = c.execute('SELECT * FROM stores WHERE code=?', (code,)).fetchone()
        created = False
        if not row:
            if not create:
                return None
            display = requested_name or code
            c.execute('INSERT INTO stores(code,name) VALUES(?,?)', (code, display))
            row = c.execute('SELECT * FROM stores WHERE code=?', (code,)).fetchone()
            created = True
        elif requested_name and row['name'] == row['code']:
            # Replace the auto-generated placeholder name once the owner supplies one.
            c.execute('UPDATE stores SET name=? WHERE id=?', (requested_name, row['id']))
            row = c.execute('SELECT * FROM stores WHERE id=?', (row['id'],)).fetchone()
    if not row:
        return None
    store = dict(row)
    store['created'] = created
    return store


def idempotency_key():
    raw = request.headers.get('X-Idempotency-Key', '').strip()
    if not raw:
        return ''
    store = getattr(request, 'store', None) or resolve_store()
    if not store:
        return raw
    return f"{store['code']}:{raw}"


def store_id():
    store = getattr(request, 'store', None) or resolve_store()
    return store['id'] if store else None


@store_api.before_request
def replay_idempotent_request():
    key = idempotency_key()
    if not key:
        return None
    user = current_user()
    if not user:
        return None
    request.idempotency_user_id = user['id']
    with connect() as c:
        saved = c.execute('SELECT response_body,status_code FROM api_idempotency WHERE idem_key=? AND user_id=?',
                          (key, user['id'])).fetchone()
    if saved:
        from flask import Response
        return Response(saved['response_body'], status=saved['status_code'], mimetype='application/json')
    return None


@store_api.after_request
def save_idempotent_response(response):
    key = idempotency_key()
    uid = getattr(request, 'idempotency_user_id', None)
    if key and uid is not None and request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and response.status_code < 500:
        try:
            with connect() as c:
                c.execute('INSERT OR IGNORE INTO api_idempotency(idem_key,user_id,response_body,status_code) VALUES(?,?,?,?)',
                          (key, uid, response.get_data(as_text=True), response.status_code))
        except Exception:
            current_app.logger.exception('Could not persist API idempotency response')
    return response


def resolve_store_by_id(sid):
    """The store a per-person token is bound to, without header resolution."""
    with connect() as c:
        row = c.execute('SELECT * FROM stores WHERE id=?', (sid,)).fetchone()
    if not row:
        return None
    store = dict(row)
    store['created'] = False
    return store


def lookup_personal_token(bearer):
    with connect() as c:
        row = c.execute('SELECT * FROM api_tokens WHERE token_hash=? AND active=1',
                        (token_fingerprint(bearer),)).fetchone()
    return dict(row) if row else None


def auth():
    """Access control in three levels:
    - A valid per-person token (issued through /tokens) opens only the store it
      was issued for, no matter what X-Store-Code says.
    - A master token from REMINDER_API_TOKENS acts on any requested store and
      may manage tokens.
    - If neither a master token exists nor any active per-person token has been
      issued, the API stays open exactly like before."""
    def deco(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            bearer = bearer_token()
            personal = lookup_personal_token(bearer) if bearer else None
            if personal:
                request.token_label = (personal['label'] or '').strip() or 'store'
                if personal['store_id']:
                    request.store = resolve_store_by_id(personal['store_id'])
                    if not request.store:
                        return jsonify(error='store_not_found'), 403
                else:
                    request.store = resolve_store()
                request.store_user = default_store_user()
                try:
                    with connect() as c:
                        c.execute('UPDATE api_tokens SET last_used_at=CURRENT_TIMESTAMP WHERE id=?',
                                  (personal['id'],))
                except Exception:
                    current_app.logger.exception('Could not stamp token usage')
                return fn(*args, **kwargs)
            masters = master_tokens()
            if masters:
                if bearer in masters:
                    request.store = resolve_store()
                    request.store_user = default_store_user()
                    request.token_label = 'manager'
                    return fn(*args, **kwargs)
                return jsonify(error='unauthorized'), 401
            with connect() as c:
                locked = c.execute('SELECT 1 FROM api_tokens WHERE active=1 LIMIT 1').fetchone()
            if locked:
                # Once at least one personal token is issued, the API is closed
                # to everyone else — even to holders of an old build.
                return jsonify(error='unauthorized'), 401
            request.store = resolve_store()
            request.store_user = default_store_user()
            request.token_label = 'shared'
            return fn(*args, **kwargs)
        return wrapped
    return deco


def master_only():
    """Token management is reserved for REMINDER_API_TOKENS holders."""
    def deco(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            masters = master_tokens()
            if not masters or bearer_token() not in masters:
                return jsonify(error='unauthorized'), 401
            return fn(*args, **kwargs)
        return wrapped
    return deco


def product_mutation_allowed():
    """Product edit/delete is reserved for the master token. While the server is
    still open (no master configured and no personal token issued) it stays
    allowed so the first setup can work."""
    bearer = bearer_token()
    if bearer and bearer in master_tokens():
        return True
    masters = master_tokens()
    with connect() as c:
        locked = c.execute('SELECT 1 FROM api_tokens WHERE active=1 LIMIT 1').fetchone()
    return not masters and not locked


@store_api.get('/tokens')
@master_only()
def tokens_list():
    with connect() as c:
        rows = c.execute('''SELECT t.id,t.label,t.active,t.created_at,t.last_used_at,s.code store_code
          FROM api_tokens t LEFT JOIN stores s ON s.id=t.store_id
          WHERE t.active=1 ORDER BY t.id DESC''').fetchall()
    return jsonify(tokens=[dict(x) for x in rows])


@store_api.get('/stores')
@master_only()
def stores_list():
    """The stores a new token can be bound to, for the issuing panel."""
    with connect() as c:
        rows = c.execute('SELECT id,code,name FROM stores ORDER BY code').fetchall()
    return jsonify(stores=[dict(x) for x in rows])


@store_api.get('/stores/overview')
@master_only()
def stores_overview():
    """Which store has which (active) admin, and when each was last used."""
    with connect() as c:
        stores = c.execute('SELECT id,code,name FROM stores ORDER BY code').fetchall()
        tokens = c.execute('''SELECT label,last_used_at,store_id FROM api_tokens
          WHERE active=1 ORDER BY last_used_at DESC''').fetchall()
    by_store = {}
    for t in tokens:
        by_store.setdefault(t['store_id'], []).append(t)
    out = []
    for s in stores:
        admins = [{'label': (t['label'] or 'بدون نام'),
                   'last_used_at': t['last_used_at']}
                  for t in by_store.get(s['id'], [])]
        out.append({'code': s['code'], 'name': s['name'],
                    'admins': admins, 'admin_count': len(admins)})
    return jsonify(stores=out)


@store_api.post('/tokens')
@master_only()
def tokens_create():
    b = request.get_json(silent=True) or {}
    label = str(b.get('label', '')).strip()[:80]
    # Every personal token is bound to exactly one store: its holder can only
    # open that store, no matter what X-Store-Code says.
    code = normalize_store_code(b.get('store_code', ''))
    if not code:
        return jsonify(error='store_required'), 400
    raw = secrets.token_urlsafe(24)
    with connect() as c:
        row = c.execute('SELECT id FROM stores WHERE code=?', (code,)).fetchone()
        sid = row['id'] if row else c.execute(
            'INSERT INTO stores(code,name) VALUES(?,?)', (code, code)).lastrowid
        c.execute('INSERT INTO api_tokens(label,token_hash,store_id) VALUES(?,?,?)',
                  (label, token_fingerprint(raw), sid))
    # The raw token is shown exactly once; only its SHA-256 is stored.
    return jsonify(ok=True, token=raw), 201


@store_api.delete('/tokens/<int:tid>')
@master_only()
def tokens_revoke(tid):
    with connect() as c:
        c.execute('UPDATE api_tokens SET active=0 WHERE id=?', (tid,))
    return jsonify(ok=True)


def audit(c, user_id, action, detail=''):
    actor = str(getattr(request, 'token_label', '') or '')
    try:
        c.execute('INSERT INTO audit_log(store_id,user_id,action,detail,actor) VALUES(?,?,?,?,?)',
                  (store_id(), user_id, action, str(detail)[:500], actor[:80]))
    except Exception:
        current_app.logger.exception('Could not write audit log')


def fetch_product_rows(c, sid):
    # The catalog is shared; a store only sees its own expiry batches.
    return c.execute('''SELECT p.id,p.name,p.barcode,p.brand,p.product_type,c.name category,b.id batch_id,b.quantity,b.expiry_date,
      (SELECT bic.counted_quantity FROM batch_inventory_checks bic WHERE bic.batch_id=b.id ORDER BY bic.checked_at DESC,bic.id DESC LIMIT 1) checked_quantity,
      (SELECT bic.checked_at FROM batch_inventory_checks bic WHERE bic.batch_id=b.id ORDER BY bic.checked_at DESC,bic.id DESC LIMIT 1) checked_at,
      (SELECT u.display_name FROM batch_inventory_checks bic JOIN users u ON u.id=bic.user_id WHERE bic.batch_id=b.id ORDER BY bic.checked_at DESC,bic.id DESC LIMIT 1) checked_by
      FROM products p LEFT JOIN categories c ON c.id=p.category_id
      LEFT JOIN batches b ON b.product_id=p.id AND b.store_id=?
      WHERE p.store_id IS NULL ORDER BY p.name,b.expiry_date''', (sid,)).fetchall()


@store_api.get('/products')
@auth()
def products_get():
    with connect() as c:
        rows = fetch_product_rows(c, store_id())
    return jsonify(products=[dict(x) for x in rows], store=request.store)


@store_api.post('/products')
@auth()
def product_create():
    b = request.get_json(silent=True) or {}
    name = str(b.get('name', '')).strip(); cat = str(b.get('category', '')).strip()
    expiry = str(b.get('expiry_date', '')).strip(); barcode = str(b.get('barcode', '')).strip()
    brand = str(b.get('brand', '')).strip(); product_type = str(b.get('product_type', '')).strip()
    try:
        qty = int(b.get('quantity', 0))
    except (TypeError, ValueError):
        return jsonify(error='invalid_quantity'), 400
    # A product may be created first and receive its expiry batches later.
    if not name or qty < 0 or (expiry and not valid_date(expiry)):
        return jsonify(error='invalid_product_or_batch'), 400
    with connect() as c:
        if cat:
            c.execute('INSERT OR IGNORE INTO categories(name) VALUES(?)', (cat,))
            cid = c.execute('SELECT id FROM categories WHERE name=?', (cat,)).fetchone()['id']
        else:
            cid = None
        # The catalog is shared between stores: an identical barcode or name
        # reuses the existing product instead of creating a duplicate.
        existing = None
        if barcode:
            existing = c.execute('SELECT id FROM products WHERE barcode=?', (barcode,)).fetchone()
        if not existing:
            existing = c.execute('SELECT id FROM products WHERE lower(name)=lower(?)', (name,)).fetchone()
        if existing:
            pid = existing['id']
            batch_id = None
            if expiry:
                batch_id = c.execute('INSERT INTO batches(product_id,store_id,quantity,expiry_date) VALUES(?,?,?,?)',
                                     (pid, store_id(), qty, expiry)).lastrowid
            audit(c, request.store_user['id'], 'product_reuse', name)
            return jsonify(ok=True, id=pid, batch_id=batch_id, existing=True), 200
        cur = c.execute('INSERT INTO products(name,barcode,brand,product_type,category_id,created_by) VALUES(?,?,?,?,?,?)',
                        (name, barcode, brand, product_type, cid, request.store_user['id']))
        pid = cur.lastrowid
        batch_id = None
        if expiry:
            batch_cur = c.execute('INSERT INTO batches(product_id,store_id,quantity,expiry_date) VALUES(?,?,?,?)',
                                  (pid, store_id(), qty, expiry))
            batch_id = batch_cur.lastrowid
        audit(c, request.store_user['id'], 'product_create', name)
    return jsonify(ok=True, id=pid, batch_id=batch_id), 201


@store_api.post('/products/<int:pid>/batches')
@auth()
def batch_create(pid):
    b = request.get_json(silent=True) or {}
    try:
        qty = int(b.get('quantity', 0))
    except (TypeError, ValueError):
        return jsonify(error='invalid_quantity'), 400
    expiry = str(b.get('expiry_date', ''))
    if qty < 0 or not valid_date(expiry):
        return jsonify(error='invalid_batch'), 400
    with connect() as c:
        if not c.execute('SELECT id FROM products WHERE id=?', (pid,)).fetchone():
            return jsonify(error='not_found'), 404
        cur = c.execute('INSERT INTO batches(product_id,store_id,quantity,expiry_date) VALUES(?,?,?,?)',
                        (pid, store_id(), qty, expiry))
    return jsonify(ok=True, batch_id=cur.lastrowid), 201


@store_api.post('/batches/<int:bid>/check')
@auth()
def batch_inventory_check(bid):
    body = request.get_json(silent=True) or {}
    try:
        qty = int(body.get('counted_quantity'))
    except (TypeError, ValueError):
        return jsonify(error='invalid_quantity'), 400
    if qty < 0:
        return jsonify(error='invalid_quantity'), 400
    user = request.store_user
    with connect() as c:
        batch = c.execute('''SELECT b.id FROM batches b
          WHERE b.id=? AND b.store_id=?''', (bid, store_id())).fetchone()
        if not batch:
            return jsonify(error='not_found'), 404
        c.execute('UPDATE batches SET quantity=? WHERE id=?', (qty, bid))
        c.execute('INSERT INTO batch_inventory_checks(batch_id,user_id,counted_quantity) VALUES(?,?,?)',
                  (bid, user['id'], qty))
    return jsonify(ok=True, counted_quantity=qty)


@store_api.patch('/batches/<int:bid>')
@auth()
def batch_update(bid):
    b = request.get_json(silent=True) or {}
    with connect() as c:
        batch = c.execute('''SELECT b.* FROM batches b
          WHERE b.id=? AND b.store_id=?''', (bid, store_id())).fetchone()
        if not batch:
            return jsonify(error='not_found'), 404
        try:
            qty = int(b.get('quantity', batch['quantity']))
        except (TypeError, ValueError):
            return jsonify(error='invalid_quantity'), 400
        expiry = str(b.get('expiry_date', batch['expiry_date']))
        if qty < 0 or not valid_date(expiry):
            return jsonify(error='invalid_batch'), 400
        c.execute('UPDATE batches SET quantity=?,expiry_date=? WHERE id=?', (qty, expiry, bid))
    return jsonify(ok=True)


@store_api.delete('/batches/<int:bid>')
@auth()
def batch_delete(bid):
    with connect() as c:
        c.execute('DELETE FROM batches WHERE id=? AND store_id=?', (bid, store_id()))
    return jsonify(ok=True)


@store_api.patch('/products/<int:pid>')
@auth()
def product_update(pid):
    if not product_mutation_allowed():
        return jsonify(error='master_required'), 403
    b = request.get_json(silent=True) or {}
    name = str(b.get('name', '')).strip()
    barcode = str(b.get('barcode', '')).strip()
    category = str(b.get('category', '')).strip()
    brand = str(b.get('brand', '')).strip()
    product_type = str(b.get('product_type', '')).strip()
    if not name:
        return jsonify(error='name_required'), 400
    with connect() as c:
        if not c.execute('SELECT id FROM products WHERE id=?', (pid,)).fetchone():
            return jsonify(error='not_found'), 404
        cid = None
        if category:
            c.execute('INSERT OR IGNORE INTO categories(name) VALUES(?)', (category,))
            cid = c.execute('SELECT id FROM categories WHERE name=?', (category,)).fetchone()['id']
        c.execute('UPDATE products SET name=?,barcode=?,brand=?,product_type=?,category_id=? WHERE id=?',
                  (name, barcode, brand, product_type, cid, pid))
    return jsonify(ok=True)


@store_api.delete('/products/<int:pid>')
@auth()
def product_delete(pid):
    if not product_mutation_allowed():
        return jsonify(error='master_required'), 403
    # Deleting from the shared catalog removes the product for every store.
    with connect() as c:
        c.execute('DELETE FROM products WHERE id=?', (pid,))
    return jsonify(ok=True)


@store_api.get('/categories')
@auth()
def categories_get():
    with connect() as c:
        rows = c.execute('SELECT id,name FROM categories ORDER BY name').fetchall()
    return jsonify(categories=[dict(x) for x in rows])


@store_api.get('/bootstrap')
@auth()
def bootstrap():
    """Everything the Android app needs, in one round-trip. No login is involved."""
    u = request.store_user
    sid = store_id()
    with connect() as c:
        products = [dict(x) for x in fetch_product_rows(c, sid)]
        categories = [dict(x) for x in c.execute('SELECT id,name FROM categories ORDER BY name').fetchall()]
        ledger = [dict(x) for x in c.execute('''SELECT m.id,m.product_id,m.kind,m.quantity,m.note,m.moved_on,
          m.created_at,p.name product_name,u.display_name created_by_name
          FROM stock_movements m JOIN products p ON p.id=m.product_id
          LEFT JOIN users u ON u.id=m.created_by
          WHERE m.store_id=?
          ORDER BY m.moved_on DESC,m.id DESC LIMIT 500''', (sid,)).fetchall()]
        prices = [dict(x) for x in c.execute('''SELECT pc.id,pc.product_id,pc.shelf_price,pc.cash_price,pc.note,
          pc.status,pc.checked_on,pc.created_at,pc.reviewed_by,pc.reviewed_at,p.name product_name,
          u.display_name created_by_name,ru.display_name reviewed_by_name
          FROM price_checks pc JOIN products p ON p.id=pc.product_id
          LEFT JOIN users u ON u.id=pc.created_by
          LEFT JOIN users ru ON ru.id=pc.reviewed_by
          WHERE pc.store_id=?
          ORDER BY pc.id DESC LIMIT 300''', (sid,)).fetchall()]
        transfers = [dict(x) for x in c.execute('''SELECT t.id,t.product_id,t.kind,t.quantity,t.branch_no,
          t.transfer_date,t.created_at,p.name product_name,u.display_name created_by_name
          FROM transfers t JOIN products p ON p.id=t.product_id
          LEFT JOIN users u ON u.id=t.created_by
          WHERE t.store_id=?
          ORDER BY t.transfer_date DESC,t.id DESC LIMIT 500''', (sid,)).fetchall()]
    return jsonify(profile={'id': u['id'], 'username': u['username'],
                            'display_name': u['display_name']},
                   store=request.store,
                   server_time=datetime.now(timezone.utc).isoformat(),
                   version=API_VERSION, products=products, ledger=ledger, prices=prices,
                   transfers=transfers, categories=categories)


@store_api.get('/version')
def version():
    return jsonify(service='reminder-store-api', version=API_VERSION)


@store_api.get('/whoami')
def whoami():
    """Tells a holder what its token opens, without touching any data."""
    bearer = bearer_token()
    personal = lookup_personal_token(bearer) if bearer else None
    if personal:
        store = resolve_store_by_id(personal['store_id']) if personal['store_id'] else resolve_store(create=False)
        return jsonify(kind='personal', label=personal['label'],
                       store=({'code': store['code'], 'name': store['name']} if store else None))
    if bearer and bearer in master_tokens():
        return jsonify(kind='master')
    masters = master_tokens()
    with connect() as c:
        locked = c.execute('SELECT 1 FROM api_tokens WHERE active=1 LIMIT 1').fetchone()
    if not masters and not locked:
        # Open mode: nothing is registered yet, so no token can be identified.
        return jsonify(kind='open')
    return jsonify(error='unauthorized'), 401


@store_api.get('/ledger')
@auth()
def ledger_get():
    start = request.args.get('from', '0001-01-01')
    end = request.args.get('to', '9999-12-31')
    if not valid_date(start) or not valid_date(end) or start > end:
        return jsonify(error='invalid_date_range'), 400
    with connect() as c:
        rows = c.execute('''SELECT m.id,m.product_id,m.kind,m.quantity,m.note,m.moved_on,m.created_at,
          p.name product_name,u.display_name created_by_name
          FROM stock_movements m JOIN products p ON p.id=m.product_id
          LEFT JOIN users u ON u.id=m.created_by
          WHERE m.store_id=? AND m.moved_on BETWEEN ? AND ?
          ORDER BY m.moved_on DESC,m.id DESC LIMIT 500''',
          (store_id(), start, end)).fetchall()
    return jsonify(ledger=[dict(x) for x in rows])


@store_api.post('/ledger')
@auth()
def ledger_create():
    b = request.get_json(silent=True) or {}
    try:
        product_id = int(b.get('product_id'))
        quantity = int(b.get('quantity'))
    except (TypeError, ValueError):
        return jsonify(error='invalid_product_or_quantity'), 400
    kind = str(b.get('kind', '')).strip()
    moved_on = str(b.get('moved_on') or date.today().isoformat())
    note = str(b.get('note', '')).strip()[:300]
    if kind not in ('in', 'out') or quantity <= 0 or not valid_date(moved_on):
        return jsonify(error='invalid_movement'), 400
    with connect() as c:
        if not c.execute('SELECT id FROM products WHERE id=?', (product_id,)).fetchone():
            return jsonify(error='not_found'), 404
        cur = c.execute('''INSERT INTO stock_movements(product_id,store_id,kind,quantity,note,moved_on,created_by)
          VALUES(?,?,?,?,?,?,?)''', (product_id, store_id(), kind, quantity, note, moved_on, request.store_user['id']))
        audit(c, request.store_user['id'], 'ledger_create', f'{kind} {quantity} product={product_id}')
    return jsonify(ok=True, id=cur.lastrowid), 201


@store_api.delete('/ledger/<int:mid>')
@auth()
def ledger_delete(mid):
    with connect() as c:
        c.execute('DELETE FROM stock_movements WHERE id=? AND store_id=?', (mid, store_id()))
        audit(c, request.store_user['id'], 'ledger_delete', f'id={mid}')
    return jsonify(ok=True)


@store_api.get('/transfers')
@auth()
def transfers_get():
    start = request.args.get('from', '0001-01-01')
    end = request.args.get('to', '9999-12-31')
    kind = request.args.get('kind', '')
    if not valid_date(start) or not valid_date(end) or start > end:
        return jsonify(error='invalid_date_range'), 400
    with connect() as c:
        query = '''SELECT t.id,t.product_id,t.kind,t.quantity,t.branch_no,t.transfer_date,t.created_at,
          p.name product_name,u.display_name created_by_name
          FROM transfers t JOIN products p ON p.id=t.product_id
          LEFT JOIN users u ON u.id=t.created_by
          WHERE t.store_id=? AND t.transfer_date BETWEEN ? AND ?'''
        params = [store_id(), start, end]
        if kind in ('in', 'out'):
            query += ' AND t.kind=?'
            params.append(kind)
        query += ' ORDER BY t.transfer_date DESC,t.id DESC LIMIT 500'
        rows = c.execute(query, params).fetchall()
    return jsonify(transfers=[dict(x) for x in rows])


@store_api.post('/transfers')
@auth()
def transfer_create():
    b = request.get_json(silent=True) or {}
    try:
        product_id = int(b.get('product_id'))
        quantity = int(b.get('quantity'))
    except (TypeError, ValueError):
        return jsonify(error='invalid_product_or_quantity'), 400
    kind = str(b.get('kind', '')).strip()
    branch_no = str(b.get('branch_no', '')).strip()
    transfer_date = str(b.get('transfer_date') or date.today().isoformat())
    note = str(b.get('note', '')).strip()[:300]
    if kind not in ('in', 'out') or quantity <= 0 or not valid_date(transfer_date):
        return jsonify(error='invalid_transfer'), 400
    with connect() as c:
        if not c.execute('SELECT id FROM products WHERE id=?', (product_id,)).fetchone():
            return jsonify(error='not_found'), 404
        cur = c.execute('''INSERT INTO transfers(product_id,store_id,kind,quantity,branch_no,transfer_date,created_by)
          VALUES(?,?,?,?,?,?,?)''', (product_id, store_id(), kind, quantity, branch_no, transfer_date, request.store_user['id']))
        audit(c, request.store_user['id'], 'transfer_create', f'{kind} {quantity} product={product_id} branch={branch_no}')
    return jsonify(ok=True, id=cur.lastrowid), 201


@store_api.delete('/transfers/<int:tid>')
@auth()
def transfer_delete(tid):
    with connect() as c:
        c.execute('DELETE FROM transfers WHERE id=? AND store_id=?', (tid, store_id()))
        audit(c, request.store_user['id'], 'transfer_delete', f'id={tid}')
    return jsonify(ok=True)


@store_api.get('/prices')
@auth()
def prices_get():
    status = request.args.get('status', '')
    with connect() as c:
        if status in ('open', 'closed'):
            rows = c.execute('''SELECT pc.*,p.name product_name,u.display_name created_by_name
              FROM price_checks pc JOIN products p ON p.id=pc.product_id
              LEFT JOIN users u ON u.id=pc.created_by WHERE pc.status=? AND pc.store_id=?
              ORDER BY pc.id DESC LIMIT 300''', (status, store_id())).fetchall()
        else:
            rows = c.execute('''SELECT pc.*,p.name product_name,u.display_name created_by_name
              FROM price_checks pc JOIN products p ON p.id=pc.product_id
              LEFT JOIN users u ON u.id=pc.created_by WHERE pc.store_id=?
              ORDER BY pc.id DESC LIMIT 300''', (store_id(),)).fetchall()
    return jsonify(prices=[dict(x) for x in rows])


@store_api.post('/prices')
@auth()
def price_create():
    b = request.get_json(silent=True) or {}
    try:
        product_id = int(b.get('product_id'))
        shelf = int(b.get('shelf_price'))
        cash = int(b.get('cash_price'))
    except (TypeError, ValueError):
        return jsonify(error='invalid_prices'), 400
    checked_on = str(b.get('checked_on') or date.today().isoformat())
    note = str(b.get('note', '')).strip()[:300]
    if shelf < 0 or cash < 0 or shelf == cash or not valid_date(checked_on):
        return jsonify(error='invalid_prices'), 400
    with connect() as c:
        if not c.execute('SELECT id FROM products WHERE id=?', (product_id,)).fetchone():
            return jsonify(error='not_found'), 404
        cur = c.execute('''INSERT INTO price_checks(product_id,store_id,shelf_price,cash_price,note,checked_on,created_by)
          VALUES(?,?,?,?,?,?,?)''', (product_id, store_id(), shelf, cash, note, checked_on, request.store_user['id']))
        price_id = cur.lastrowid
        audit(c, request.store_user['id'], 'price_report', f'product={product_id} shelf={shelf} cash={cash}')
    return jsonify(ok=True, id=price_id), 201


@store_api.patch('/prices/<int:cid>')
@auth()
def price_update(cid):
    b = request.get_json(silent=True) or {}
    status = str(b.get('status', '')).strip()
    if status not in ('open', 'closed'):
        return jsonify(error='invalid_status'), 400
    with connect() as c:
        row = c.execute('''SELECT pc.id FROM price_checks pc
          WHERE pc.id=? AND pc.store_id=?''', (cid, store_id())).fetchone()
        if not row:
            return jsonify(error='not_found'), 404
        if status == 'closed':
            c.execute('UPDATE price_checks SET status=?,closed_by=?,closed_at=CURRENT_TIMESTAMP WHERE id=?',
                      (status, request.store_user['id'], cid))
        else:
            c.execute('UPDATE price_checks SET status=?,closed_by=NULL,closed_at=NULL WHERE id=?', (status, cid))
        audit(c, request.store_user['id'], 'price_status', f'id={cid} status={status}')
    return jsonify(ok=True)


@store_api.delete('/prices/<int:cid>')
@auth()
def price_delete(cid):
    with connect() as c:
        c.execute('DELETE FROM price_checks WHERE id=? AND store_id=?', (cid, store_id()))
        audit(c, request.store_user['id'], 'price_delete', f'id={cid}')
    return jsonify(ok=True)


@store_api.patch('/prices/<int:cid>/approve')
@auth()
def price_approve(cid):
    u = request.store_user
    with connect() as c:
        row = c.execute('''SELECT pc.id,pc.created_by FROM price_checks pc
          WHERE pc.id=? AND pc.store_id=?''', (cid, store_id())).fetchone()
        if not row:
            return jsonify(error='not_found'), 404
        c.execute('UPDATE price_checks SET status=\'approved\',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?',
                  (u['id'], cid))
        audit(c, u['id'], 'price_approve', f'id={cid}')
    return jsonify(ok=True)


@store_api.patch('/prices/<int:cid>/reject')
@auth()
def price_reject(cid):
    u = request.store_user
    with connect() as c:
        row = c.execute('''SELECT pc.id,pc.created_by FROM price_checks pc
          WHERE pc.id=? AND pc.store_id=?''', (cid, store_id())).fetchone()
        if not row:
            return jsonify(error='not_found'), 404
        c.execute('UPDATE price_checks SET status=\'rejected\',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?',
                  (u['id'], cid))
        audit(c, u['id'], 'price_reject', f'id={cid}')
    return jsonify(ok=True)


@store_api.get('/notifications')
@auth()
def notifications_get():
    u = request.store_user
    try:
        limit = min(max(int(request.args.get('limit', 50)), 1), 200)
    except (TypeError, ValueError):
        limit = 50
    with connect() as c:
        rows = c.execute('''SELECT id,type,title,body,read_at,created_at FROM notifications
          WHERE user_id=? AND store_id=? ORDER BY created_at DESC LIMIT ?''',
          (u['id'], store_id(), limit)).fetchall()
    return jsonify(notifications=[dict(x) for x in rows])


@store_api.patch('/notifications/<int:nid>/read')
@auth()
def notification_read(nid):
    u = request.store_user
    with connect() as c:
        row = c.execute('SELECT id FROM notifications WHERE id=? AND user_id=? AND store_id=?',
                        (nid, u['id'], store_id())).fetchone()
        if not row:
            return jsonify(error='not_found'), 404
        from datetime import datetime
        c.execute('UPDATE notifications SET read_at=? WHERE id=?', (datetime.now(timezone.utc).isoformat(), nid))
    return jsonify(ok=True)


@store_api.get('/history')
@auth()
def history_get():
    try:
        limit = min(max(int(request.args.get('limit', 150)), 1), 500)
    except (TypeError, ValueError):
        limit = 150
    u = request.store_user
    with connect() as c:
        rows = c.execute('''SELECT a.id,a.action,a.detail,a.created_at,a.actor,u.display_name
          FROM audit_log a LEFT JOIN users u ON u.id=a.user_id
          WHERE a.store_id=?
          ORDER BY a.id DESC LIMIT ?''', (store_id(), limit)).fetchall()
    return jsonify(history=[dict(x) for x in rows])


def request_status_payload(row, include_token=False):
    out = {'id': row['id'], 'label': row['label'], 'store_code': row['store_code'],
           'status': row['status'], 'created_at': row['created_at'], 'decided_at': row['decided_at']}
    # The raw key leaves the server exactly once, to the requester, after approval.
    if include_token and row['status'] == 'approved' and row['token_plain']:
        out['token'] = row['token_plain']
    return out


@store_api.post('/access-requests')
def access_request_create():
    """No token needed: this is the gate itself. It only queues a request."""
    b = request.get_json(silent=True) or {}
    label = str(b.get('label', '')).strip()[:80]
    code = normalize_store_code(b.get('store_code', ''))
    if not label:
        return jsonify(error='label_required'), 400
    if not code:
        return jsonify(error='store_required'), 400
    rid = secrets.token_urlsafe(16)
    with connect() as c:
        pending = c.execute("SELECT COUNT(*) n FROM access_requests WHERE status='pending'").fetchone()['n']
        if pending >= 100:
            return jsonify(error='too_many_requests'), 429
        twin = c.execute("SELECT id FROM access_requests WHERE status='pending' AND lower(label)=lower(?) AND store_code=?",
                         (label, code)).fetchone()
        if twin:
            return jsonify(ok=True, id=twin['id'], status='pending', duplicate=True), 200
        c.execute('INSERT INTO access_requests(id,label,store_code) VALUES(?,?,?)', (rid, label, code))
    return jsonify(ok=True, id=rid, status='pending'), 201


@store_api.get('/access-requests')
@master_only()
def access_requests_list():
    with connect() as c:
        rows = c.execute('SELECT * FROM access_requests ORDER BY created_at DESC,id DESC LIMIT 200').fetchall()
    return jsonify(requests=[request_status_payload(r) for r in rows])


@store_api.get('/access-requests/<rid>')
def access_request_get(rid):
    """Polled by the requester while the gate is open."""
    with connect() as c:
        row = c.execute('SELECT * FROM access_requests WHERE id=?', (rid,)).fetchone()
    if not row:
        return jsonify(error='not_found'), 404
    return jsonify(request_status_payload(row, include_token=True))


@store_api.post('/access-requests/<rid>/claim')
def access_request_claim(rid):
    """The requester's app got the key; wipe the raw copy from the server."""
    with connect() as c:
        row = c.execute('SELECT status FROM access_requests WHERE id=?', (rid,)).fetchone()
        if not row:
            return jsonify(error='not_found'), 404
        if row['status'] == 'approved':
            c.execute("UPDATE access_requests SET status='claimed',token_plain='',decided_at=CURRENT_TIMESTAMP WHERE id=?",
                      (rid,))
    return jsonify(ok=True)


@store_api.post('/access-requests/<rid>/approve')
@master_only()
def access_request_approve(rid):
    raw = secrets.token_urlsafe(24)
    with connect() as c:
        row = c.execute('SELECT * FROM access_requests WHERE id=?', (rid,)).fetchone()
        if not row:
            return jsonify(error='not_found'), 404
        if row['status'] != 'pending':
            return jsonify(error='invalid_status'), 400
        sid = c.execute('SELECT id FROM stores WHERE code=?', (row['store_code'],)).fetchone()
        sid = sid['id'] if sid else c.execute('INSERT INTO stores(code,name) VALUES(?,?)',
                                              (row['store_code'], row['store_code'])).lastrowid
        c.execute('INSERT INTO api_tokens(label,token_hash,store_id) VALUES(?,?,?)',
                  (row['label'], token_fingerprint(raw), sid))
        c.execute("UPDATE access_requests SET status='approved',token_hash=?,token_plain=?,decided_at=CURRENT_TIMESTAMP WHERE id=?",
                  (token_fingerprint(raw), raw, rid))
        try:
            c.execute('INSERT INTO audit_log(store_id,user_id,action,detail,actor) VALUES(?,?,?,?,?)',
                      (sid, None, 'access_request_approve',
                       'rid=%s label=%s store=%s' % (rid, row['label'], row['store_code']), 'manager'))
        except Exception:
            current_app.logger.exception('Could not write audit log')
    return jsonify(ok=True, id=rid, label=row['label'], store_code=row['store_code'], token=raw), 201


@store_api.post('/access-requests/<rid>/reject')
@master_only()
def access_request_reject(rid):
    with connect() as c:
        row = c.execute('SELECT status FROM access_requests WHERE id=?', (rid,)).fetchone()
        if not row:
            return jsonify(error='not_found'), 404
        if row['status'] != 'pending':
            return jsonify(error='invalid_status'), 400
        c.execute("UPDATE access_requests SET status='rejected',token_plain='',decided_at=CURRENT_TIMESTAMP WHERE id=?",
                  (rid,))
    return jsonify(ok=True)


def register_store_api(app):
    # Resolve current_app safely while the module-level Flask app is being imported.
    with app.app_context():
        init_store_db()
    app.register_blueprint(store_api)
