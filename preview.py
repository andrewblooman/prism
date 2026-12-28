import app

if app.env.get("DATABASE_URL"):
    raise SystemExit("Demo only. Unset DATABASE_URL.")
app.initialize()
html = (app.root / "index.html").read_text()
(app.root / "Prism.html").write_text(
    html.replace("<script>", "<script>window.sample=" + app.snapshot().decode() + ";\n")
)
