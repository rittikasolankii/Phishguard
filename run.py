"""Start the development server:  python run.py"""
import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # debug stays off: Flask's debugger allows running code if exposed (e.g. via ngrok)
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")))
