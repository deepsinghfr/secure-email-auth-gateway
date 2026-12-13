from flask import Flask, render_template, request
from app.parser import parse_raw_headers

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024  # 128 KiB lab input limit


@app.route("/", methods=["GET", "POST"])
def index():
    report = None
    error = None
    raw_headers = ""
    if request.method == "POST":
        raw_headers = request.form.get("headers", "")
        try:
            report = parse_raw_headers(raw_headers)
        except ValueError as exc:
            error = str(exc)
        except Exception:
            error = "Unable to parse these headers. Check that the input contains valid email header lines."
    return render_template("index.html", report=report, error=error, raw_headers=raw_headers)


@app.errorhandler(413)
def too_large(_error):
    return "Input too large. Maximum header size is 128 KiB.", 413
