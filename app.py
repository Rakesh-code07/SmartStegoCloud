"""Main Flask + Flask-SocketIO application factory for SmartStego Cloud."""

from __future__ import annotations

from flask import Flask, jsonify, render_template
from flask_cors import CORS
from flask_socketio import SocketIO

from config import Config
from db import init_db
from routes.auth import auth_bp
from routes.chat import chat_bp
from routes.files import files_bp
from routes.security import security_bp
from routes.stego import stego_bp
from routes.users import users_bp
from sockets import register_socket_handlers


def create_app(initialize_database: bool = True) -> tuple[Flask, SocketIO]:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(Config)
    Config.ensure_directories()

    CORS(app, supports_credentials=True)
    socketio = SocketIO(
        app,
        cors_allowed_origins="*",
        async_mode="threading",
        manage_session=True,
    )

    if initialize_database:
        init_db()

    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(chat_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(stego_bp)
    app.register_blueprint(security_bp)

    register_socket_handlers(socketio)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/health")
    def health():
        return jsonify({"status": "ok", "app": "SmartStego Cloud"})

    @app.errorhandler(413)
    def too_large(_err):
        return jsonify({"error": "Uploaded payload exceeds the maximum allowed size (30 MB)."}), 413

    return app, socketio


if __name__ == "__main__":
    application, sio = create_app(initialize_database=True)
    sio.run(application, host=Config.HOST, port=Config.PORT, debug=(Config.FLASK_ENV == "development"))
