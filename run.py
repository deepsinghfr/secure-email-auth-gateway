from app.web import app

if __name__ == "__main__":
    # Local lab only. Use a production WSGI server for deployment.
    app.run(host="127.0.0.1", port=5000, debug=False)
