import os
import logging
from flask import Flask, redirect, url_for, session, jsonify
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
import base64
import json

logging.basicConfig(level=logging.INFO)
load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]

okta_domain = os.environ["OKTA_DOMAIN"].rstrip("/")
client_id = os.environ["OKTA_CLIENT_ID"]
client_secret = os.environ["OKTA_CLIENT_SECRET"]

oauth = OAuth(app)

okta = oauth.register(
    name="okta",
    client_id=client_id,
    client_secret=client_secret,
    server_metadata_url=f"{okta_domain}/.well-known/openid-configuration",
    client_kwargs={
        "scope": "openid profile email groups"
    },
)

@app.get("/")
def home():
    user = session.get("user")
    if user:
        return (
            "<h1>Logged in ✅</h1>"
            '<p><a href="/me">View claims</a></p>'
            '<p><a href="/logout">Logout</a></p>'
        )
    return (
        "<h1>Not logged in</h1>"
        '<p><a href="/login">Login with Okta</a></p>'
    )

@app.get("/login")
def login():
    redirect_uri = url_for("auth_callback", _external=True)
    app.logger.info("REDIRECT_URI = %s", redirect_uri)
    return okta.authorize_redirect(
        redirect_uri,
        acr_values="urn:okta:loa:2",
        prompt="login",
        max_age=0,
    )

@app.get("/authorization-code/callback")
def auth_callback():
    token = okta.authorize_access_token()
    userinfo = okta.userinfo(token=token)

    session["user"] = dict(userinfo)
    session["token"] = {
        "access_token": token.get("access_token"),
        "id_token": token.get("id_token"),
        "expires_at": token.get("expires_at"),
    }
    return redirect(url_for("home"))

@app.get("/me")
def me():
    if "user" not in session:
        return redirect(url_for("home"))
    id_token = session.get("token", {}).get("id_token")
    result = {"userinfo": session["user"]}
    if id_token:
        _, payload = decode_jwt_no_verify(id_token)
        result["id_token_claims"] = payload
    return jsonify(result)

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

def decode_jwt_no_verify(jwt):
    header_b64, payload_b64, signature_b64 = jwt.split(".")

    def b64decode(data):
        data += "=" * (-len(data) % 4)  # padding
        return base64.urlsafe_b64decode(data)

    header = json.loads(b64decode(header_b64))
    payload = json.loads(b64decode(payload_b64))

    return header, payload

@app.get("/id-token")
def id_token():
    token = session.get("token", {}).get("id_token")
    if not token:
        return {"error": "Not logged in"}, 401

    header, payload = decode_jwt_no_verify(token)
    return {
        "raw": token,
        "header": header,
        "payload": payload,
    }

if __name__ == "__main__":
    app.run(debug=True)
