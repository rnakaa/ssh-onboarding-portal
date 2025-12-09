from flask import Flask, redirect, url_for, session, request, render_template
from google.oauth2 import id_token
from google_auth_oauthlib.flow import Flow
import os
import subprocess

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY")

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
ALLOWED_DOMAIN = os.getenv("ALLOWED_DOMAIN")

flow = Flow.from_client_secrets_file(
    "client_secret.json",
    scopes=["https://www.googleapis.com/auth/userinfo.email",
            "openid", "https://www.googleapis.com/auth/userinfo.profile"],
    redirect_uri=os.getenv("GOOGLE_REDIRECT_URI")
)

@app.route("/")
def index():
    return render_template("login.html")

@app.route("/login")
def login():
    auth_url, _ = flow.authorization_url(prompt="consent")
    return redirect(auth_url)

@app.route("/callback")
def callback():
    flow.fetch_token(authorization_response=request.url)
    credentials = flow.credentials
    request_session = flow.authorized_session()
    user_info = request_session.get("https://www.googleapis.com/userinfo/v2/me").json()

    email = user_info["email"]
    username = email.split("@")[0]

    if not email.endswith("@" + ALLOWED_DOMAIN):
        return "Permission denied", 403

    # Linuxユーザー作成処理
    subprocess.run(["sudo", "useradd", "-m", username], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    session["username"] = username
    return redirect("/upload_key")

@app.route("/upload_key", methods=["GET", "POST"])
def upload_key():
    if "username" not in session:
        return redirect("/")

    username = session["username"]

    if request.method == "POST":
        pubkey = request.form["pubkey"].strip()

        home = f"/home/{username}"
        ssh_dir = f"{home}/.ssh"
        auth_keys = f"{ssh_dir}/authorized_keys"

        os.makedirs(ssh_dir, exist_ok=True)
        with open(auth_keys, "a") as f:
            f.write(pubkey + "\n")

        subprocess.run(["sudo", "chown", "-R", f"{username}:{username}", ssh_dir])
        return "鍵を登録しました！"

    return render_template("upload_key.html", username=username)

if __name__ == "__main__":
    app.run(host="0.0.0.0")

