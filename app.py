
import os, secrets, sqlite3
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
PER_PAGE = 6
STATUSES = ["Pending", "Preparing", "Delivered", "Cancelled"]

# table, list query, search columns, filter column, filter options, form fields
RES = {
 "food": ("foods", "SELECT f.*, c.name category FROM foods f JOIN categories c ON c.id=f.category_id",
          ["f.name", "c.name"], "f.category_id", "SELECT id, name FROM categories",
          {"name": str, "category_id": int, "price": float}),
 "category": ("categories", "SELECT * FROM categories", ["name", "type"], "type",
          "SELECT DISTINCT type, type FROM categories", {"name": str, "type": str}),
 "customer": ("customers", "SELECT * FROM customers", ["name", "phone", "city"], "city",
          "SELECT DISTINCT city, city FROM customers", {"name": str, "phone": str, "city": str}),
 "order": ("orders", "SELECT o.*, c.name customer, f.name food FROM orders o "
          "JOIN customers c ON c.id=o.customer_id JOIN foods f ON f.id=o.food_id",
          ["c.name", "f.name"], "o.status", "VALUES " + ",".join(f"('{s}','{s}')" for s in STATUSES),
          {"customer_id": int, "food_id": int, "quantity": int, "status": str}),
}

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def init_db():
    d = db()
    d.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, type TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS foods(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
      category_id INTEGER NOT NULL REFERENCES categories(id), price REAL NOT NULL CHECK(price>0));
    CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
      phone TEXT UNIQUE NOT NULL, city TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,
      customer_id INTEGER NOT NULL REFERENCES customers(id), food_id INTEGER NOT NULL REFERENCES foods(id),
      quantity INTEGER NOT NULL CHECK(quantity>0), unit_price REAL NOT NULL, status TEXT NOT NULL,
      created TEXT DEFAULT (date('now')));
    """)
    if not d.execute("SELECT 1 FROM users").fetchone():
        for u, p, r in [("admin", "admin123", "admin"), ("user", "user123", "user")]:
            d.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)", (u, generate_password_hash(p), r))
        d.executemany("INSERT INTO categories(name,type) VALUES(?,?)",
            [("Starters","Veg"),("Biryani","Non-veg"),("Main Course","Veg"),("Desserts","Veg"),("Beverages","Drink")])
        foods = [("Paneer Tikka",1,220),("Gobi Manchurian",1,160),("Chicken Biryani",2,260),("Mutton Biryani",2,340),
                 ("Dal Makhani",3,190),("Veg Kolhapuri",3,210),("Belgaum Kunda",4,120),("Gulab Jamun",4,90),
                 ("Masala Chai",5,30),("Mango Lassi",5,80)]
        d.executemany("INSERT INTO foods(name,category_id,price) VALUES(?,?,?)", foods)
        d.executemany("INSERT INTO customers(name,phone,city) VALUES(?,?,?)",
            [("Aarav Patil","9000000001","Belagavi"),("Sneha Kulkarni","9000000002","Hubballi"),
             ("Rahul Desai","9000000003","Belagavi"),("Priya Naik","9000000004","Dharwad"),
             ("Imran Shaikh","9000000005","Belagavi"),("Kavya Joshi","9000000006","Pune"),
             ("Vikram Rao","9000000007","Bengaluru")])
        for i in range(16):
            food = (i * 3) % 10
            d.execute("INSERT INTO orders(customer_id,food_id,quantity,unit_price,status,created) "
                      "VALUES(?,?,?,?,?,date('now',?))",
                      (i % 7 + 1, food + 1, i % 3 + 1, foods[food][2], STATUSES[i % 4], f"-{i % 7} day"))
    d.commit()

def can_edit(kind):
    return session.get("role") == "admin" or kind in ("customer", "order")

@app.context_processor
def helpers():
    return dict(can_edit=can_edit, statuses=STATUSES)

@app.before_request
def guard():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)
    if request.endpoint not in ("index", "login", "static") and "user" not in session:
        return redirect(url_for("login"))

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/home")
def home():
    return render_template("home.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form["username"],)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session.update(user=u["username"], role=u["role"])
            return redirect(url_for("home"))
        flash("Wrong username or password.", "danger")
    return render_template("login.html")

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

K = "/<any(food,category,customer,order):kind>"

@app.route(K)
def view(kind):
    _, sql, search, fcol, opts, _ = RES[kind]
    q, f = request.args.get("q", "").strip(), request.args.get("f", "")
    where, args = [], []
    if q:
        where.append("(" + " OR ".join(f"{c} LIKE ?" for c in search) + ")")
        args += [f"%{q}%"] * len(search)
    if f:
        where.append(f"{fcol}=?")
        args.append(f)
    if where:
        sql += " WHERE " + " AND ".join(where)
    total = db().execute(f"SELECT COUNT(*) FROM ({sql})", args).fetchone()[0]
    pages = max(1, -(-total // PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = db().execute(sql + " ORDER BY 1 DESC LIMIT ? OFFSET ?",
                        args + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template(f"{kind}_view.html", kind=kind, rows=rows, q=q, f=f, page=page,
                           pages=pages, total=total, options=db().execute(opts).fetchall())

@app.route(K + "/add", methods=["GET", "POST"])
@app.route(K + "/<int:item_id>/edit", methods=["GET", "POST"])
def form(kind, item_id=None):
    if not can_edit(kind):
        abort(403)
    table, *_, fields = RES[kind]
    item = {}
    if item_id:
        row = db().execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
        if not row:
            abort(404)
        item = dict(row)
    if request.method == "POST":
        try:
            data = {k: cast(request.form[k].strip()) for k, cast in fields.items()}
            if "" in data.values() or data.get("status", STATUSES[0]) not in STATUSES:
                raise ValueError
            if kind == "order":
                food = db().execute("SELECT price FROM foods WHERE id=?", (data["food_id"],)).fetchone()
                if not food:
                    raise ValueError
                same = item.get("food_id") == data["food_id"]
                data["unit_price"] = item["unit_price"] if same else food["price"]
            if item_id:
                sets = ",".join(f"{k}=?" for k in data)
                db().execute(f"UPDATE {table} SET {sets} WHERE id=?", [*data.values(), item_id])
            else:
                marks = ",".join("?" * len(data))
                db().execute(f"INSERT INTO {table}({','.join(data)}) VALUES({marks})", list(data.values()))
            db().commit()
            flash("Record saved.", "success")
            return redirect(url_for("view", kind=kind))
        except (ValueError, sqlite3.IntegrityError):
            flash("Could not save. Check for empty, invalid or duplicate values.", "danger")
            item = request.form
    lists = {t: db().execute(f"SELECT * FROM {t} ORDER BY name").fetchall()
             for t in ("categories", "customers", "foods")}
    return render_template(f"{kind}_add.html", kind=kind, form=True, item=item, item_id=item_id, **lists)

@app.post(K + "/<int:item_id>/delete")
def delete(kind, item_id):
    if not can_edit(kind):
        abort(403)
    try:
        db().execute(f"DELETE FROM {RES[kind][0]} WHERE id=?", (item_id,))
        db().commit()
        flash("Record deleted.", "success")
    except sqlite3.IntegrityError:
        flash("This record is used elsewhere. Delete the linked records first.", "warning")
    return redirect(url_for("view", kind=kind))

@app.route("/dashboard")
def dashboard():
    one = lambda s: db().execute(s).fetchone()[0]
    stats = {"Food items": one("SELECT COUNT(*) FROM foods"), "Categories": one("SELECT COUNT(*) FROM categories"),
             "Customers": one("SELECT COUNT(*) FROM customers"), "Orders": one("SELECT COUNT(*) FROM orders"),
             "Revenue (₹)": one("SELECT COALESCE(SUM(quantity*unit_price),0) FROM orders WHERE status!='Cancelled'")}
    def chart(title, kind, sql):
        rows = db().execute(sql).fetchall()
        return dict(title=title, type=kind, labels=[r[0] for r in rows], data=[r[1] for r in rows])
    money = "SUM(o.quantity*o.unit_price) FROM orders o JOIN foods f ON f.id=o.food_id "
    live = "WHERE o.status!='Cancelled' "
    charts = [
        chart("Orders by status", "doughnut", "SELECT status, COUNT(*) FROM orders GROUP BY status"),
        chart("Revenue by category", "bar", f"SELECT c.name, {money} JOIN categories c ON c.id=f.category_id {live} GROUP BY c.id"),
        chart("Daily revenue", "line", f"SELECT o.created, {money} {live} GROUP BY o.created ORDER BY o.created"),
        chart("Top dishes by quantity", "bar", f"SELECT f.name, SUM(o.quantity) FROM orders o JOIN foods f ON f.id=o.food_id {live} GROUP BY f.id ORDER BY 2 DESC LIMIT 5")]
    return render_template("dashboard.html", stats=stats, charts=charts)

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=False)



































































































