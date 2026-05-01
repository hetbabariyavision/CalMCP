
from db import get_db
from datetime import datetime, timedelta

def save_oauth_code(code, user_id, code_challenge):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO oauth_codes (code, user_id, code_challenge) VALUES (?,?,?)",
        (code, user_id, code_challenge)
    )
    conn.commit()
    conn.close()


def get_oauth_code(code):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT user_id, code_challenge FROM oauth_codes WHERE code=?",
        (code,)
    )
    row = cur.fetchone()
    conn.close()
    return row


def save_user_token(user_id, access_token, refresh_token):
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO user_tokens (user_id, access_token, refresh_token)
        VALUES (?,?,?)
        ON CONFLICT(user_id)
        DO UPDATE SET
            access_token=excluded.access_token,
            refresh_token=excluded.refresh_token
    """, (user_id, access_token, refresh_token))

    conn.commit()
    conn.close()



def save_google_token(user_id, access_token, refresh_token):
    conn = get_db()
    cur = conn.cursor()

    expires_at = datetime.utcnow() + timedelta(hours=1)

    cur.execute("""
        INSERT INTO google_tokens (user_id, access_token, refresh_token, expires_at)
        VALUES (?,?,?,?)
        ON CONFLICT(user_id)
        DO UPDATE SET
            access_token=excluded.access_token,
            refresh_token=excluded.refresh_token,
            expires_at=excluded.expires_at
    """, (user_id, access_token, refresh_token, expires_at))

    conn.commit()
    conn.close()


def get_google_token(user_id):
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT access_token, refresh_token, expires_at FROM google_tokens WHERE user_id=?",
        (user_id,)
    )

    row = cur.fetchone()
    conn.close()
    return row

def is_expired(expires_at):
    return datetime.utcnow() > datetime.fromisoformat(expires_at)

def save_google_tokens(user_id: str, access_token: str, refresh_token: str, email: str):
    conn = get_db()
    conn.execute("""
        INSERT INTO google_tokens (user_id, access_token, refresh_token, email)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            access_token=excluded.access_token,
            refresh_token=excluded.refresh_token,
            email=excluded.email
    """, (user_id, access_token, refresh_token, email))
    conn.commit()

def get_google_tokens(user_id: str):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM google_tokens WHERE user_id = ?", (user_id,)
    ).fetchone()
    return dict(row) if row else None