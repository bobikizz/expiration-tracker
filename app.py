import csv
import io
import os
import secrets
from datetime import date, datetime, time
from decimal import Decimal, InvalidOperation
from functools import wraps
from pathlib import Path

import click
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for, Response)
from werkzeug.security import generate_password_hash, check_password_hash

BASE = Path(__file__).resolve().parent
DRIVER = 'Microsoft Access Driver (*.mdb, *.accdb)'
UNITS = ('шт.', 'кг', 'г', 'л', 'мл', 'упак.')
UNKNOWN_UNIT = 'не указана'

# Названия полей исходной базы Access.
TABLES = {
    'Пользователь': 'КодПользователя ИмяПользователя Email ХэшПароля Роль ДатаРегистрации',
    'КатегорииТовара': 'КодКатегории НазваниеКатегории ДнейДоПредупреждения КодПользователя',
    'МестоХранения': 'КодМеста НазваниеМеста КодПользователя',
    'Товар': 'КодТовара НазваниеТовара Количество ДатаДобавления СрокГодности СтатусТовара КодПользователя КодКатегории КодМеста ЕдиницаИзмерения',
    'ОперацияСписания': 'КодОперации ТипОперации ИзмененноеКоличество ДатаОперации КодТовара КодПользователя ЕдиницаИзмерения'
}


def connect():
    import pyodbc
    path = Path(os.getenv('ACCESS_FILE', BASE / 'ExpirationTracker.accdb')).resolve()
    if not path.is_file():
        raise FileNotFoundError(f'Не найден файл базы Access: {path}')
    if DRIVER not in pyodbc.drivers():
        raise RuntimeError('Не установлен драйвер Microsoft Access ODBC нужной разрядности.')
    return pyodbc.connect(f'DRIVER={{{DRIVER}}};DBQ={path};', autocommit=False)


def check_db():
    conn = connect()
    try:
        for table, fields in TABLES.items():
            columns = ', '.join(f'[{field}]' for field in fields.split())
            rows(conn, f'SELECT TOP 1 {columns} FROM [{table}]')
    finally:
        conn.close()


def rows(conn, sql, params=()):
    cursor = conn.cursor()
    try:
        cursor.execute(sql, tuple(params))
        names = [col[0].lower() if col[0].isascii() else col[0] for col in cursor.description]
        return [dict(zip(names, row)) for row in cursor.fetchall()]
    finally:
        cursor.close()


def one(conn, sql, params=()):
    result = rows(conn, sql, params)
    return result[0] if result else None


def as_date(value):
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value)[:10])


def access_date(value):
    return datetime.combine(value, time.min)


def parse_quantity(value, unit=None):
    try:
        number = Decimal(str(value).strip().replace(',', '.'))
        if not number.is_finite() or not 0 < number <= 1000000 or number != number.quantize(Decimal('0.001')):
            raise ValueError('Некорректное количество')
        if unit in ('шт.', 'упак.') and number != number.to_integral_value():
            raise ValueError('Для штук и упаковок требуется целое количество')
        return float(number)
    except InvalidOperation as error:
        raise ValueError('Некорректное количество') from error


def status(quantity, expiry, warning, today=None):
    if quantity <= 0:
        return 'использован'
    left = (as_date(expiry) - (today or date.today())).days
    if left < 0:
        return 'просрочен'
    if left <= warning:
        return 'скоро истекает'
    return 'активен'


app = Flask(__name__)
key_file = Path(__file__).with_name('.secret_key')
if os.getenv('SECRET_KEY'):
    app.secret_key = os.environ['SECRET_KEY']
else:
    if not key_file.exists():
        try:
            with key_file.open('x') as file:
                file.write(secrets.token_hex(32))
        except FileExistsError:
            pass
    app.secret_key = key_file.read_text().strip()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')

PRODUCTS = '''SELECT t.[КодТовара] AS [id], t.[НазваниеТовара] AS [name],
 t.[Количество] AS [quantity], t.[ЕдиницаИзмерения] AS [unit], t.[ДатаДобавления] AS [added], t.[СрокГодности] AS [expiry],
 t.[СтатусТовара] AS [saved_status], t.[КодКатегории] AS [category_id],
 t.[КодМеста] AS [location_id], c.[НазваниеКатегории] AS [category],
 c.[ДнейДоПредупреждения] AS [warning], m.[НазваниеМеста] AS [location]
 FROM ([Товар] AS t INNER JOIN [КатегорииТовара] AS c
 ON t.[КодКатегории] = c.[КодКатегории]) INNER JOIN [МестоХранения] AS m
 ON t.[КодМеста] = m.[КодМеста] WHERE t.[КодПользователя] = ? AND c.[КодПользователя] = t.[КодПользователя] AND m.[КодПользователя] = t.[КодПользователя]'''


def db():
    if 'conn' not in g:
        g.conn = connect()
    return g.conn


@app.teardown_appcontext
def close_db(error):
    conn = g.pop('conn', None)
    if conn is not None:
        conn.close()


@app.before_request
def load_user():
    if request.method == 'POST':
        token = session.get('csrf', '')
        if not token or not secrets.compare_digest(token, request.form.get('csrf', '')):
            abort(400, 'Недействительная форма. Обновите страницу.')
    if 'csrf' not in session:
        session['csrf'] = secrets.token_hex(24)
    g.user = None
    if session.get('uid'):
        g.user = one(db(), '''SELECT [КодПользователя] AS [id], [ИмяПользователя] AS [name],
            [Роль] AS [role], [Email] FROM [Пользователь] WHERE [КодПользователя] = ?''', (session['uid'],))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user:
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if str(g.user['role']).lower() not in ('администратор', 'admin'):
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.template_filter('shortdate')
def shortdate(value):
    return as_date(value).strftime('%d.%m.%Y')


@app.template_filter('dateinput')
def dateinput(value):
    return as_date(value).isoformat()


@app.context_processor
def common():
    return dict(today=date.today(), csrf=session.get('csrf', ''),
                is_admin=bool(g.get('user') and str(g.user['role']).lower() in ('admin', 'администратор')))


def categories():
    return rows(db(), """SELECT [КодКатегории] AS [id], [НазваниеКатегории] AS [name],
        [ДнейДоПредупреждения] AS [warning] FROM [КатегорииТовара]
        WHERE [КодПользователя]=? ORDER BY [НазваниеКатегории]""", (g.user['id'],))


def locations():
    return rows(db(), '''SELECT [КодМеста] AS [id], [НазваниеМеста] AS [name] FROM [МестоХранения]
        WHERE [КодПользователя] = ? ORDER BY [НазваниеМеста]''', (g.user['id'],))


def products():
    items = rows(db(), PRODUCTS + ' ORDER BY t.[СрокГодности], t.[КодТовара]', (g.user['id'],))
    for item in items:
        item['days'] = (as_date(item['expiry']) - date.today()).days
        item['status'] = status(item['quantity'], item['expiry'], item['warning'])
    return items


def product(id):
    item = next((p for p in products() if p['id'] == id), None)
    if item is None:
        abort(404)
    return item


def refresh_statuses(items):
    changed = [p for p in items if p['status'] != str(p['saved_status']).lower()]
    for p in changed:
        db().cursor().execute('UPDATE [Товар] SET [СтатусТовара] = ? WHERE [КодТовара] = ? AND [КодПользователя] = ? AND [Количество] = ? AND [СрокГодности] = ? AND [КодКатегории] = ?',
                              (p['status'], p['id'], g.user['id'], p['quantity'], p['expiry'], p['category_id']))
    if changed:
        db().commit()


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        if not (1 <= len(name) <= 100 and 3 <= len(email) <= 150 and '@' in email and 8 <= len(password) <= 128):
            flash('Укажите имя, электронную почту и пароль от 8 символов.', 'error')
        elif one(db(), 'SELECT [КодПользователя] FROM [Пользователь] WHERE [Email] = ?', (email,)):
            flash('Эта почта уже зарегистрирована.', 'error')
        elif one(db(), 'SELECT [КодПользователя] FROM [Пользователь] WHERE [ИмяПользователя] = ?', (name,)):
            flash('Это имя уже занято.', 'error')
        else:
            db().cursor().execute('INSERT INTO [Пользователь] ([ИмяПользователя], [Email], [ХэшПароля], [Роль], [ДатаРегистрации]) VALUES (?, ?, ?, ?, ?)',
                                  (name, email, generate_password_hash(password, method='pbkdf2:sha256:600000'), 'пользователь', datetime.now()))
            db().commit()
            flash('Регистрация завершена. Теперь можно войти.', 'success')
            return redirect(url_for('login'))
    return render_template('auth.html', register=True)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        login_name = request.form.get('login', '').strip()
        user = one(db(), 'SELECT [КодПользователя] AS [id], [ХэшПароля] AS [password] FROM [Пользователь] WHERE [Email] = ?', (login_name,))
        if not user:
            matches = rows(db(), 'SELECT [КодПользователя] AS [id], [ХэшПароля] AS [password] FROM [Пользователь] WHERE [ИмяПользователя] = ?', (login_name,))
            user = matches[0] if len(matches) == 1 else None
        password = request.form.get('password', '')
        try:
            valid = bool(user and check_password_hash(str(user['password']), password))
        except (ValueError, TypeError):
            valid = False
        if valid:
            session.clear()
            session['uid'] = user['id']
            session['csrf'] = secrets.token_hex(24)
            return redirect(url_for('index'))
        flash('Неверный логин или пароль.', 'error')
    return render_template('auth.html', register=False)


@app.post('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.get('/')
@login_required
def index():
    items = products()
    refresh_statuses(items)
    active = [p for p in items if p['quantity'] > 0]
    counts = dict(total=len(active), soon=sum(p['status'] == 'скоро истекает' for p in active),
                  expired=sum(p['status'] == 'просрочен' for p in active))
    urgent = [p for p in active if p['status'] != 'активен']
    return render_template('index.html', counts=counts, urgent=urgent)


@app.get('/products')
@login_required
def product_list():
    items = products()
    refresh_statuses(items)
    q = request.args.get('q', '').strip()
    state = request.args.get('state', '')
    category = request.args.get('category', '')
    location = request.args.get('location', '')
    items = [p for p in items if (not q or q.lower() in p['name'].lower())
             and (not state or state == p['status'])
             and (not category or category == str(p['category_id']))
             and (not location or location == str(p['location_id']))]
    return render_template('products.html', items=items, categories=categories(), locations=locations())


@app.route('/products/new', methods=['GET', 'POST'])
@app.route('/products/<int:id>/edit', methods=['GET', 'POST'])
@login_required
def edit_product(id=None):
    item = product(id) if id is not None else None
    if item and item['quantity'] == 0:
        abort(400, 'Списанный товар нельзя редактировать.')
    cats, locs = categories(), locations()
    if request.method == 'POST':
        try:
            name = request.form['name'].strip()
            unit = request.form['unit']
            if unit not in UNITS:
                raise ValueError
            qty = parse_quantity(request.form['quantity'], unit)
            expiry = date.fromisoformat(request.form['expiry'])
            cat = int(request.form['category'])
            loc = int(request.form['location'])
            selected = next(c for c in cats if c['id'] == cat)
            if not (1 <= len(name) <= 150 and 0 < qty <= 1000000 and loc in [l['id'] for l in locs]):
                raise ValueError
        except (ValueError, KeyError, StopIteration):
            flash('Проверьте название, количество, единицу измерения, дату, категорию и место хранения. Штуки и упаковки указываются целыми числами.', 'error')
        else:
            state = status(qty, expiry, selected['warning'])
            if item:
                cursor = db().cursor()
                cursor.execute('UPDATE [Товар] SET [НазваниеТовара]=?, [Количество]=?, [ЕдиницаИзмерения]=?, [СрокГодности]=?, [КодКатегории]=?, [КодМеста]=?, [СтатусТовара]=? WHERE [КодТовара]=? AND [КодПользователя]=? AND [Количество]=?',
                                      (name, qty, unit, access_date(expiry), cat, loc, state, id, g.user['id'], item['quantity']))
                if cursor.rowcount != 1:
                    db().rollback()
                    flash('Остаток изменился. Откройте карточку еще раз.', 'error')
                    return redirect(url_for('product_list'))
            else:
                db().cursor().execute('INSERT INTO [Товар] ([НазваниеТовара], [Количество], [ЕдиницаИзмерения], [ДатаДобавления], [СрокГодности], [СтатусТовара], [КодПользователя], [КодКатегории], [КодМеста]) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                                      (name, qty, unit, datetime.now(), access_date(expiry), state, g.user['id'], cat, loc))
            db().commit()
            flash('Изменения сохранены.' if item else 'Товар добавлен.', 'success')
            return redirect(url_for('product_list'))
    return render_template('product_form.html', item=item, categories=cats, locations=locs, units=UNITS)


@app.route('/products/<int:id>/delete', methods=['GET', 'POST'])
@login_required
def delete_product(id):
    item = product(id)
    conn = db()
    if one(conn, 'SELECT [КодОперации] FROM [ОперацияСписания] WHERE [КодТовара]=?', (id,)):
        flash('У товара есть операции в журнале. Удалить его нельзя, чтобы сохранить историю.', 'error')
        return redirect(url_for('product_list'))
    if request.method == 'POST':
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM [Товар] WHERE [КодТовара]=? AND [КодПользователя]=?', (id, g.user['id']))
            if cursor.rowcount != 1:
                conn.rollback()
                abort(404)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cursor.close()
        flash('Товар удален.', 'success')
        return redirect(url_for('product_list'))
    return render_template('confirm_delete.html', title='Удаление товара', name=item['name'],
                           description='Карточка товара будет удалена из базы. Отменить удаление нельзя.',
                           cancel=url_for('product_list'))


@app.route('/products/<int:id>/writeoff', methods=['GET', 'POST'])
@login_required
def writeoff(id):
    item = product(id)
    if item['quantity'] == 0:
        abort(400, 'Товар уже списан.')
    if item['unit'] not in UNITS:
        flash('Сначала укажите единицу измерения товара.', 'error')
        return redirect(url_for('edit_product', id=id))
    types = ['использован', 'списан']
    if request.method == 'POST':
        try:
            qty = parse_quantity(request.form['quantity'], item['unit'])
            if request.form.get('unit') != item['unit']:
                raise ValueError
            reason = request.form['reason']
            if not 0 < qty <= item['quantity'] or reason not in types:
                raise ValueError
        except (ValueError, KeyError):
            flash('Проверьте тип операции, количество и единицу измерения. Штуки и упаковки указываются целыми числами.', 'error')
        else:
            remaining = float(Decimal(str(item['quantity'])) - Decimal(str(qty)))
            conn = db()
            cursor = conn.cursor()
            try:
                cursor.execute('UPDATE [Товар] SET [Количество]=?, [СтатусТовара]=? WHERE [КодТовара]=? AND [КодПользователя]=? AND [Количество]=? AND [ЕдиницаИзмерения]=?',
                               (remaining, status(remaining, item['expiry'], item['warning']), id, g.user['id'], item['quantity'], item['unit']))
                if cursor.rowcount != 1:
                    conn.rollback()
                    flash('Остаток изменился. Повторите операцию.', 'error')
                    return redirect(url_for('writeoff', id=id))
                cursor.execute('INSERT INTO [ОперацияСписания] ([ТипОперации], [ИзмененноеКоличество], [ЕдиницаИзмерения], [ДатаОперации], [КодТовара], [КодПользователя]) VALUES (?, ?, ?, ?, ?, ?)',
                               (reason, qty, item['unit'], datetime.now(), id, g.user['id']))
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                cursor.close()
            flash('Операция сохранена.', 'success')
            return redirect(url_for('product_list'))
    return render_template('writeoff.html', item=item, types=types)


@app.route('/locations', methods=['GET', 'POST'])
@login_required
def location_list():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        if not 1 <= len(name) <= 100 or any(l['name'].lower() == name.lower() for l in locations()):
            flash('Введите новое название места хранения.', 'error')
        else:
            db().cursor().execute('INSERT INTO [МестоХранения] ([НазваниеМеста], [КодПользователя]) VALUES (?, ?)', (name, g.user['id']))
            db().commit()
            flash('Место хранения добавлено.', 'success')
            return redirect(url_for('location_list'))
    return render_template('locations.html', items=locations())


@app.post('/locations/<int:id>/delete')
@login_required
def delete_location(id):
    if id not in [l['id'] for l in locations()]:
        abort(404)
    if one(db(), 'SELECT [КодТовара] FROM [Товар] WHERE [КодМеста]=?', (id,)):
        flash('Нельзя удалить место, которое указано в карточке товара.', 'error')
    else:
        db().cursor().execute('DELETE FROM [МестоХранения] WHERE [КодМеста]=? AND [КодПользователя]=?', (id, g.user['id']))
        db().commit()
        flash('Место удалено.', 'success')
    return redirect(url_for('location_list'))


@app.route('/categories', methods=['GET', 'POST'])
@login_required
def category_list():
    if request.method == 'POST':
        try:
            name = request.form['name'].strip()
            warning = int(request.form['warning'])
            id = int(request.form.get('id', 0))
            if not 1 <= len(name) <= 100 or not 0 <= warning <= 365:
                raise ValueError
            if id and id not in [c['id'] for c in categories()]:
                abort(404)
            if any(c['name'].lower() == name.lower() and c['id'] != id for c in categories()):
                raise ValueError
        except (KeyError, ValueError):
            flash('Проверьте название и период предупреждения (0–365 дней).', 'error')
        else:
            if id:
                db().cursor().execute('UPDATE [КатегорииТовара] SET [НазваниеКатегории]=?, [ДнейДоПредупреждения]=? WHERE [КодКатегории]=? AND [КодПользователя]=?', (name, warning, id, g.user['id']))
            else:
                db().cursor().execute('INSERT INTO [КатегорииТовара] ([НазваниеКатегории], [ДнейДоПредупреждения], [КодПользователя]) VALUES (?, ?, ?)', (name, warning, g.user['id']))
            db().commit()
            refresh_statuses(products())
            flash('Категория сохранена.', 'success')
            return redirect(url_for('category_list'))
    return render_template('categories.html', items=categories())


@app.route('/categories/<int:id>/delete', methods=['GET', 'POST'])
@login_required
def delete_category(id):
    category = next((c for c in categories() if c['id'] == id), None)
    if category is None:
        abort(404)
    conn = db()
    if one(conn, 'SELECT TOP 1 [КодТовара] FROM [Товар] WHERE [КодКатегории]=?', (id,)):
        flash('Категория используется в товарах. Сначала перенесите товары в другую категорию.', 'error')
        return redirect(url_for('category_list'))
    if request.method == 'POST':
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM [КатегорииТовара] WHERE [КодКатегории]=? AND [КодПользователя]=?', (id, g.user['id']))
            if cursor.rowcount != 1:
                abort(404)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cursor.close()
        flash('Категория удалена.', 'success')
        return redirect(url_for('category_list'))
    return render_template('confirm_delete.html', title='Удаление категории', name=category['name'],
                           description='Категория будет удалена из вашего списка.', cancel=url_for('category_list'))


def operations():
    return rows(db(), '''SELECT o.[КодОперации] AS [id], o.[ДатаОперации] AS [date],
        t.[НазваниеТовара] AS [name], o.[ТипОперации] AS [reason], o.[ИзмененноеКоличество] AS [quantity], o.[ЕдиницаИзмерения] AS [unit]
        FROM [ОперацияСписания] AS o INNER JOIN [Товар] AS t ON o.[КодТовара]=t.[КодТовара]
        WHERE o.[КодПользователя]=? AND t.[КодПользователя]=? ORDER BY o.[ДатаОперации] DESC, o.[КодОперации] DESC''', (g.user['id'], g.user['id']))


@app.get('/history')
@login_required
def history():
    items = operations()
    totals, unit_totals, _ = summarize_operations(items)
    return render_template('history.html', items=items, totals=totals, unit_totals=unit_totals)


@app.get('/history/export')
@login_required
def export_history():
    output = io.StringIO()
    writer = csv.writer(output, delimiter=';')
    writer.writerow(['Дата', 'Товар', 'Тип операции', 'Количество', 'Единица измерения'])
    for op in operations():
        name = op['name']
        if name.lstrip().startswith(('=', '+', '-', '@')):
            name = "'" + name
        reason = op['reason']
        if reason.lstrip().startswith(('=', '+', '-', '@')):
            reason = "'" + reason
        writer.writerow([op['date'], name, reason, op['quantity'], op['unit'] if op['unit'] in UNITS else UNKNOWN_UNIT])
    return Response('\ufeff' + output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=writeoffs.csv'})


def summarize_operations(items, start=None, end=None):
    counts = {'использован': 0, 'списан': 0}
    units, months = {}, {}
    for op in items:
        day = as_date(op['date'])
        if (start and day < start) or (end and day > end):
            continue
        kind = str(op['reason']).strip().lower()
        if kind not in counts:
            continue
        unit = op.get('unit')
        if unit not in UNITS:
            unit = UNKNOWN_UNIT
        counts[kind] += 1
        month = day.strftime('%Y-%m')
        total = units.setdefault(unit, {'unit': unit, 'used': Decimal(0),
                                        'written': Decimal(0), 'count': 0})
        group = months.setdefault((month, unit), {'month': month, 'unit': unit,
                                                  'used': Decimal(0), 'written': Decimal(0), 'count': 0})
        for row in (total, group):
            row['count'] += 1
            if unit != UNKNOWN_UNIT:
                row['used' if kind == 'использован' else 'written'] += Decimal(str(op['quantity']))
    return counts, [units[key] for key in UNITS + (UNKNOWN_UNIT,) if key in units], [months[key] for key in sorted(months, reverse=True)]


@app.get('/statistics')
@login_required
def statistics():
    start_text = request.args.get('start', '')
    end_text = request.args.get('end', '')
    try:
        start = date.fromisoformat(start_text) if start_text else None
        end = date.fromisoformat(end_text) if end_text else None
        if start and end and start > end:
            raise ValueError
    except ValueError:
        flash('Укажите правильный период: дата начала не должна быть позже даты окончания.', 'error')
        return redirect(url_for('statistics'))
    totals, unit_totals, months = summarize_operations(operations(), start, end)
    items = products()
    counts = {state: sum(p['status'] == state for p in items)
              for state in ('активен', 'скоро истекает', 'просрочен', 'использован')}
    return render_template('statistics.html', totals=totals, unit_totals=unit_totals, months=months, counts=counts,
                           start=start_text, end=end_text)


@app.get('/admin')
@admin_required
def admin_panel():
    conn = db()
    counts = {
        'users': one(conn, 'SELECT COUNT(*) AS [total] FROM [Пользователь]')['total'],
        'admins': one(conn, 'SELECT COUNT(*) AS [total] FROM [Пользователь] WHERE [Роль]=? OR [Роль]=?', ('администратор', 'admin'))['total'],
        'products': one(conn, 'SELECT COUNT(*) AS [total] FROM [Товар]')['total'],
        'categories': one(conn, 'SELECT COUNT(*) AS [total] FROM [КатегорииТовара]')['total'],
    }
    return render_template('admin.html', counts=counts)


@app.cli.command('check-db')
def check_database():
    check_db()
    click.echo('Подключение установлено. Все пять таблиц доступны.')


@app.cli.command('make-admin')
@click.argument('email')
def make_admin(email):
    user = one(db(), 'SELECT [КодПользователя] AS [id] FROM [Пользователь] WHERE [Email]=?', (email.strip().lower(),))
    if not user:
        raise click.ClickException('Пользователь не найден. Сначала зарегистрируйтесь.')
    db().cursor().execute('UPDATE [Пользователь] SET [Роль]=? WHERE [КодПользователя]=?', ('администратор', user['id']))
    db().commit()
    click.echo('Роль изменена.')


@app.route('/users', methods=['GET', 'POST'])
@admin_required
def user_list():
    if request.method == 'POST':
        user_id = request.form.get('id', type=int)
        role = request.form.get('role', '')
        if role not in ('пользователь', 'администратор') or not user_id:
            abort(400)
        if user_id == g.user['id']:
            flash('Свою роль изменить нельзя.', 'error')
        elif not one(db(), 'SELECT [КодПользователя] FROM [Пользователь] WHERE [КодПользователя]=?', (user_id,)):
            abort(404)
        else:
            db().cursor().execute('UPDATE [Пользователь] SET [Роль]=? WHERE [КодПользователя]=?', (role, user_id))
            db().commit()
            flash('Роль пользователя изменена.', 'success')
        return redirect(url_for('user_list'))
    items = rows(db(), '''SELECT [КодПользователя] AS [id], [ИмяПользователя] AS [name],
        [Email], [Роль] AS [role], [ДатаРегистрации] AS [registered]
        FROM [Пользователь] ORDER BY [ИмяПользователя]''')
    return render_template('users.html', items=items)


@app.route('/users/<int:id>/delete', methods=['GET', 'POST'])
@admin_required
def delete_user(id):
    if id == g.user['id']:
        flash('Нельзя удалить собственную учетную запись.', 'error')
        return redirect(url_for('user_list'))
    conn = db()
    user = one(conn, 'SELECT [ИмяПользователя] AS [name] FROM [Пользователь] WHERE [КодПользователя]=?', (id,))
    if not user:
        abort(404)
    if request.method == 'POST':
        cursor = conn.cursor()
        try:
            cursor.execute('DELETE FROM [ОперацияСписания] WHERE [КодПользователя]=?', (id,))
            cursor.execute('DELETE FROM [Товар] WHERE [КодПользователя]=?', (id,))
            cursor.execute('DELETE FROM [МестоХранения] WHERE [КодПользователя]=?', (id,))
            cursor.execute('DELETE FROM [КатегорииТовара] WHERE [КодПользователя]=?', (id,))
            cursor.execute('DELETE FROM [Пользователь] WHERE [КодПользователя]=?', (id,))
            if cursor.rowcount != 1:
                conn.rollback()
                abort(404)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cursor.close()
        flash('Пользователь и его данные удалены.', 'success')
        return redirect(url_for('user_list'))
    return render_template('confirm_delete.html', title='Удаление пользователя', name=user['name'],
                           description='Будут удалены учетная запись, все ее товары, категории, места хранения и операции. Восстановить их можно только из резервной копии.',
                           cancel=url_for('user_list'))


@app.cli.command('reset-password')
@click.argument('email')
@click.password_option()
def reset_password(email, password):
    if not 8 <= len(password) <= 128:
        raise click.ClickException('Пароль должен содержать от 8 до 128 символов.')
    user = one(db(), 'SELECT [КодПользователя] AS [id] FROM [Пользователь] WHERE [Email]=?', (email.strip().lower(),))
    if not user:
        raise click.ClickException('Пользователь не найден.')
    db().cursor().execute('UPDATE [Пользователь] SET [ХэшПароля]=? WHERE [КодПользователя]=?',
                          (generate_password_hash(password, method='pbkdf2:sha256:600000'), user['id']))
    db().commit()
    click.echo('Пароль изменен.')


@app.template_filter('qty')
def format_quantity(value):
    return format(Decimal(str(value)).normalize(), 'f')


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def error_page(error):
    return render_template('error.html', error=error), error.code


if __name__ == '__main__':
    check_db()
    app.run(host='0.0.0.0', port=2300, debug=False)

